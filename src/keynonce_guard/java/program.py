"""Class index built from tree-sitter syntax trees."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from functools import cached_property

import tree_sitter_java
from tree_sitter import Language, Node, Parser

from ..naming import meaning, secret_name

_LANGUAGE = Language(tree_sitter_java.language())
# types whose constructor or methods can raise a finding (see jca.py)
SINK_TYPES = {"SecretKeySpec", "DESKeySpec", "DESedeKeySpec", "IvParameterSpec", "GCMParameterSpec",
              "PBEKeySpec", "PBEParameterSpec", "RSAKeyGenParameterSpec", "ECGenParameterSpec",
              "SecureRandom", "Cipher", "KeyGenerator", "SecretKeyFactory", "MessageDigest",
              "KeyStore", "KeyPairGenerator",
              # Bouncy Castle, jjwt, java-jwt and Nimbus JOSE
              "KeyParameter", "ParametersWithIV", "AEADParameters", "PKCS5S2ParametersGenerator",
              "SCrypt", "BCrypt", "OpenBSDBCrypt", "Argon2Parameters", "Keys", "Algorithm",
              "MACSigner", "MACVerifier"}
MAKES = re.compile(r"(?:generate|gen|create|new|random|make|next|mint)(?=[A-Z_\d]|$)")
WEAK_TYPES = {"Random", "ThreadLocalRandom", "Math", "RandomStringUtils", "SplittableRandom"}
_SOURCES = {"Supplier", "Function", "IntFunction", "BiFunction", "UnaryOperator"}
TYPE_NODES = {"class_declaration", "interface_declaration", "enum_declaration",
              "record_declaration"}
_FILLS = {"nextBytes", "arraycopy", "read", "readFully", "get", "fill"}


def makes_secret(name: str) -> bool:
    """`generateSalt()`, `newIv()`, `makeSessionKey()`: the result has to be random."""
    return bool(MAKES.match(name)) and bool(secret_name(name) or meaning(name)[-1:] in (
        ("iv",), ("key",)))


def text(node: Node | None) -> str:
    return node.text.decode("utf-8", "replace") if node is not None and node.text else ""


def simple_type(node: Node | None) -> str:
    name = text(node).split("<")[0].strip()
    return name if name.endswith("[]") else name.rsplit(".", 1)[-1]


def walk(node: Node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


@dataclass(eq=False)
class Method:
    name: str
    node: Node
    params: list[tuple[str, str]]
    varargs: bool
    static: bool
    owner: ClassInfo


@dataclass(eq=False)
class ClassInfo:
    name: str
    path: str
    package: str
    parent: str | None
    outer: ClassInfo | None
    interfaces: list[str] = field(default_factory=list)
    counters: set[str] = field(default_factory=set)  # fields that `x++` moves on
    methods: dict[str, list[Method]] = field(default_factory=lambda: defaultdict(list))
    constructors: list[Method] = field(default_factory=list)
    # (name, type, value node or None, static) and initializer blocks, in source order
    members: list[tuple] = field(default_factory=list)
    static_names: set[str] = field(default_factory=set)
    types: dict[str, str] = field(default_factory=dict)
    changed: set[str] = field(default_factory=set)  # written outside initialisation

    @cached_property
    def key(self) -> str:
        return f"{self.path}:{self.outer.key + '$' if self.outer else ''}{self.name}"


class Program:
    def __init__(self) -> None:
        self.by_name: dict[str, list[ClassInfo]] = defaultdict(list)
        self.by_key: dict[str, ClassInfo] = {}
        self.called: dict[tuple[str, int], set[str]] = defaultdict(set)  # and in which files
        self.nodes = 0
        self._lineages: dict[str, list[ClassInfo]] = {}
        self._implementations: dict[tuple, list[Method]] = {}
        self._by_call: dict[tuple, list[Method]] | None = None

    def add(self, path: str, source: str) -> int | None:
        """Index one file; returns the line of the first syntax error, if any."""
        tree = Parser(_LANGUAGE).parse(source.encode("utf-8"))
        error = None
        package = ""
        for node in walk(tree.root_node):
            self.nodes += 1
            if (node.is_error or node.is_missing) and error is None:
                error = node.start_point[0] + 1
            if node.type == "package_declaration":
                package = text(node)[len("package"):].strip(" ;\n")
            elif node.type == "method_invocation":
                args = node.child_by_field_name("arguments")
                self.called[text(node.child_by_field_name("name")),
                            len(args.named_children) if args else 0].add(path)
        for child in tree.root_node.named_children:
            if child.type in TYPE_NODES:
                self._add_class(child, path, package, None)
        return error

    def relevant(self) -> tuple[set[int], set[str], set[object]]:
        """Methods (node ids) and classes (keys) from which a sink may be reached; the third
        set holds those that name a sink type themselves.

        Calls are matched by name and argument count only, so this over-approximates.
        """
        callers: dict[tuple, list[tuple]] = defaultdict(list)
        names: dict[tuple, list[object]] = defaultdict(list)
        reached: set[tuple] = set()
        found: set[object] = set()

        def scan(owner: object, answers_to: tuple, roots: list[Node], promise: str = "") -> None:
            names[answers_to].append(owner)
            sinks = SINK_TYPES | WEAK_TYPES if secret_name(promise) else SINK_TYPES
            if makes_secret(promise):  # `generateSalt()`
                found.add(owner)
                reached.add(answers_to)
            for node in (n for root in roots for n in walk(root)):
                if node.type in ("identifier", "type_identifier") and text(node) in sinks:
                    found.add(owner)
                    reached.add(answers_to)
                elif node.type == "method_invocation":
                    args = node.child_by_field_name("arguments")
                    callers[(text(node.child_by_field_name("name")),
                             len(args.named_children))].append((answers_to, owner))
                elif node.type == "object_creation_expression":
                    callers[("new", simple_type(node.child_by_field_name("type")))].append(
                        (answers_to, owner))

        for info in self.by_key.values():
            scan(info.key, ("new", info.name), [m[2] for m in info.members if m[2] is not None])
            for method in info.constructors:
                scan(method.node.id, ("new", info.name), [method.node])
                if info.parent in SINK_TYPES:  # `class MyKey extends SecretKeySpec`
                    found.add(method.node.id)
                    reached.add(("new", info.name))
            for methods in info.methods.values():
                for method in methods:
                    argc = "var" if method.varargs else len(method.params)
                    scan(method.node.id, (method.name, argc), [method.node], method.name)
        direct = set(found)
        # an object that keeps a key: whoever builds it decides what its methods use
        keeps = {m.node.id: ("new", info.name) for info in self.by_key.values()
                 if any(t.endswith("[]") or t in _SOURCES or t in self.by_name
                        for c in info.constructors for _, t in c.params)
                 for ms in info.methods.values() for m in ms if not m.static}
        for owner in direct:
            if owner in keeps:
                reached.add(keeps[owner])
        queue = list(reached)
        while queue:
            target = queue.pop()
            sites = callers.get(target, []) if target[1] != "var" else [
                s for key, found_sites in callers.items() if key[0] == target[0]
                for s in found_sites]
            for answers_to, owner in sites:
                found.add(owner)
                for next_one in (answers_to, keeps.get(owner)):
                    if next_one is not None and next_one not in reached:
                        reached.add(next_one)
                        queue.append(next_one)
        return ({f for f in found if isinstance(f, int)}, {f for f in found if isinstance(f, str)},
                direct)

    def _add_class(self, node: Node, path: str, package: str, outer: ClassInfo | None,
                   name: str | None = None) -> ClassInfo:
        parent = node.child_by_field_name("superclass")
        parent_name = simple_type(parent.named_children[0]) if parent else None
        info = ClassInfo(name or text(node.child_by_field_name("name")), path, package,
                         parent_name, outer)
        interfaces = node.child_by_field_name("interfaces")
        if interfaces is not None:
            info.interfaces = [simple_type(t) for t in interfaces.named_children[0].named_children]
        self.by_name[info.name].append(info)
        self.by_key[info.key] = info
        body = node.child_by_field_name("body") or next(
            (c for c in node.children if c.type == "class_body"), None)
        members = list(body.named_children) if body else []
        for extra in [m for m in members if m.type == "enum_body_declarations"]:
            members.extend(extra.named_children)
        for member in members:
            self._add_member(member, info)
        for method in [m for ms in info.methods.values() for m in ms]:
            self._collect_writes(method, info)
        return info

    def add_anonymous(self, node: Node, base: str, scope: ClassInfo) -> ClassInfo:
        name = f"{base}#{node.start_point[0] + 1}:{node.start_point[1]}"
        known = self.by_key.get(f"{scope.path}:{scope.key}${name}")
        if known:
            return known
        info = self._add_class(node, scope.path, scope.package, scope, name)
        info.parent = base
        self._lineages.pop(info.key, None)
        self.by_key[f"{scope.path}:{scope.key}${name}"] = info
        return info

    def _add_member(self, node: Node, info: ClassInfo) -> None:
        modifiers = next((text(c).split() for c in node.children if c.type == "modifiers"), [])
        static = "static" in modifiers
        if node.type in ("field_declaration", "constant_declaration"):
            static = static or node.type == "constant_declaration"
            type_name = simple_type(node.child_by_field_name("type"))
            for declarator in node.children_by_field_name("declarator"):
                name = text(declarator.child_by_field_name("name"))
                dims = "[]" if declarator.child_by_field_name("dimensions") else ""
                info.members.append(
                    (name, type_name + dims, declarator.child_by_field_name("value"), static))
                info.types[name] = type_name + dims
                if static:
                    info.static_names.add(name)
        elif node.type == "static_initializer":
            info.members.append((None, None, node.named_children[0], True))
        elif node.type == "block":
            info.members.append((None, None, node, False))
        elif node.type in ("method_declaration", "constructor_declaration"):
            params, varargs = [], False
            for p in node.child_by_field_name("parameters").named_children:
                if p.type == "formal_parameter":
                    dims = "[]" if p.child_by_field_name("dimensions") else ""
                    params.append((text(p.child_by_field_name("name")),
                                   simple_type(p.child_by_field_name("type")) + dims))
                elif p.type == "spread_parameter":
                    varargs = True
                    declarator = next(c for c in p.children if c.type == "variable_declarator")
                    params.append((text(declarator.child_by_field_name("name")), "[]"))
            name = text(node.child_by_field_name("name"))
            method = Method(name, node, params, varargs, static, info)
            if node.type == "constructor_declaration":
                info.constructors.append(method)
            else:
                info.methods[name].append(method)
        elif node.type in TYPE_NODES:
            self._add_class(node, info.path, info.package, info)

    def _collect_writes(self, method: Method, info: ClassInfo) -> None:
        def mark(node: Node | None) -> None:
            if node is not None and node.type == "array_access":
                node = node.child_by_field_name("array")
            if node is not None and node.type == "field_access":
                node = node.child_by_field_name("field")
            if node is not None and node.type == "identifier" and text(node) in info.types:
                info.changed.add(text(node))

        for node in walk(method.node):
            if node.type == "assignment_expression":
                mark(node.child_by_field_name("left"))
            elif node.type == "update_expression":
                target = node.named_children[0] if node.named_children else None
                mark(target)
                if text(target).removeprefix("this.") in info.types:
                    info.counters.add(text(target).removeprefix("this."))
            elif node.type == "method_invocation" and text(
                    node.child_by_field_name("name")) in _FILLS:
                args = node.child_by_field_name("arguments").named_children
                # arraycopy(source, from, target, ...): the source stays as it is
                for arg in args[2:3] if text(node.child_by_field_name("name")) == "arraycopy" \
                        else args:
                    mark(arg)

    # ------------------------------------------------------------------ lookup
    def resolve(self, name: str | None, scope: ClassInfo | None) -> ClassInfo | None:
        found = self.by_name.get(name or "", [])
        if len(found) > 1 and scope is not None:
            for same in ([c for c in found if c.path == scope.path],
                         [c for c in found if c.package == scope.package]):
                if len(same) == 1:
                    return same[0]
        return found[0] if len(found) == 1 else None

    def lineage(self, info: ClassInfo | None) -> list[ClassInfo]:
        if info is None:
            return []
        if info.key in self._lineages:
            return self._lineages[info.key]
        out: list[ClassInfo] = []
        self._lineages[info.key] = out
        while info is not None and info not in out:
            out.append(info)
            info = self.resolve(info.parent, info)
        return out

    def find_method(self, info: ClassInfo | None, name: str, argc: int,
                    arg_types: list[str | None] = ()) -> Method | None:
        for cls in self.lineage(info):
            fits = [m for m in cls.methods.get(name, ())
                    if len(m.params) == argc or (m.varargs and argc >= len(m.params) - 1)]
            if fits:
                return pick_overload(fits, arg_types)
        return None

    def only(self, name: str, argc: int) -> Method | None:
        """The one method of the project with this name and number of parameters."""
        if self._by_call is None:
            self._by_call = defaultdict(list)
            for info in self.by_key.values():
                for methods in info.methods.values():
                    for method in methods:
                        if method.node.child_by_field_name("body") is not None:
                            self._by_call[method.name, len(method.params)].append(method)
        found = self._by_call.get((name, argc), ())
        return found[0] if len(found) == 1 else None

    def implementations(self, info: ClassInfo, name: str, argc: int) -> list[Method]:
        cached = self._implementations.get((info.key, name, argc))
        if cached is not None:
            return cached
        out = self._implementations[(info.key, name, argc)] = []
        for classes in self.by_name.values():
            for cls in classes:
                chain = self.lineage(cls)
                if cls is not info and (info in chain or any(
                        self.resolve(i, p) is info for p in chain for i in p.interfaces)):
                    out += [m for m in cls.methods.get(name, ()) if len(m.params) == argc
                            and m.node.child_by_field_name("body")]
        return out


def pick_overload(methods: list[Method], arg_types: list[str | None]) -> Method:
    def score(method: Method) -> int:
        points = 0
        for (_, wanted), given in zip(method.params, arg_types, strict=False):
            if given == "[]" or (given == "String" and wanted.endswith("[]")):
                points += 1 if wanted.endswith("[]") and given == "[]" else -1
            else:
                points += given is not None and given == wanted
        return points - method.varargs
    return max(methods, key=score)
