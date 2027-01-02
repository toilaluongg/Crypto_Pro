"""Files of a JavaScript/TypeScript project: which to read, their syntax trees, how they import
each other, and which functions can reach a cryptographic call."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

import tree_sitter_javascript
import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")
_JS = Language(tree_sitter_javascript.language())
_TS = Language(tree_sitter_typescript.language_typescript())
_TSX = Language(tree_sitter_typescript.language_tsx())
FUNCTIONS = {"function_declaration", "function_expression", "arrow_function", "method_definition",
             "generator_function", "generator_function_declaration"}
_VENDORED = re.compile(r"(?:^|/)(?:node_modules|bower_components|jspm_packages)/")
_BUILT = re.compile(r"(?:^|/)(?:dist|build|out|lib|es|esm|cjs|umd|public)/")
_MINIFIED = re.compile(r"[.-](?:min|bundle|prod(?:uction)?)\.[cm]?js$")
_DECLARES = re.compile(r"\.d\.[cm]?ts$")
LONG_LINE = 2_000
# buffer.writeUInt32BE(n, 0), not fs.writeFileSync(path, bytes)
FILLS_ITS_OBJECT = re.compile(r"(?:fill|write(?!File|Json|Head)\w*)$")
# names whose call is a sink, or makes the value that a sink needs
SINKS = frozenset("""
createCipher createDecipher createCipheriv createDecipheriv createHmac createHash pbkdf2 pbkdf2Sync
scrypt scryptSync argon2 argon2Sync hkdf hkdfSync generateKeyPair generateKeyPairSync
createDiffieHellman createSign
createPrivateKey createSecretKey importKey encrypt decrypt deriveKey deriveBits digest sign verify
decode MD5 SHA1 PBKDF2 EvpKDF HmacMD5 HmacSHA1 HmacSHA224 HmacSHA256 HmacSHA384 HmacSHA512 jwtVerify
secretbox open box hmac pbkdf2Async scryptAsync session cookieSession expressSession cookieParser expressjwt expressJwt jwt
Strategy JwtStrategy random crypto_secretbox_easy importPKCS8 decodeJwt after
seal register registerAsync detached fromSeed getDiffieHellman start privateEncrypt privateDecrypt createECDH hash
""".split())  # noqa: SIM905
_LIBRARY = re.compile(
    r"crypto|create-hash|create-hmac|randombytes|jsonwebtoken|['\"]jose|node-forge|\bforge\b|tweetnacl|\bnacl\b|express-session|"
    r"libsodium|@noble/|@stablelib/|aes-js|fastify|sodium-native|jwt-simple|@nestjs/jwt|cookie-session|cookie-parser|express-jwt|passport-jwt|koa-jwt|\bsubtle\b|Math\.random|"
    r"process\.env\.\w*(?:SECRET|KEY|PASSWORD)\w*\s*(?:\|\||\?\?)")


@dataclass
class Module:
    path: str
    root: Node
    text: str
    imports: set[str] = field(default_factory=set)
    # names written by a function other than the one that declares them, and object properties
    # written outside a constructor: reading one elsewhere gives an unknown value
    shared: set[str] = field(default_factory=set)
    written: set[str] = field(default_factory=set)
    aliases: set[str] = field(default_factory=set)
    uses_library: bool = False


def text(node: Node | None) -> str:
    return node.text.decode("utf-8", "replace") if node is not None and node.text else ""


def walk(node: Node, into: bool = True) -> Iterator[Node]:
    """All nodes below; with `into=False` nested functions are not entered."""
    stack = [node]
    while stack:
        item = stack.pop()
        yield item
        if into or item is node or item.type not in FUNCTIONS:
            stack.extend(reversed(item.named_children))


def pattern_names(node: Node | None) -> Iterator[str]:
    if node is None:
        return
    if node.type in ("identifier", "shorthand_property_identifier_pattern"):
        yield text(node)
    elif node.type in ("assignment_pattern", "object_assignment_pattern"):
        yield from pattern_names(node.child_by_field_name("left"))
    elif node.type == "pair_pattern":
        yield from pattern_names(node.child_by_field_name("value"))
    elif node.type in ("required_parameter", "optional_parameter"):
        yield from pattern_names(node.child_by_field_name("pattern"))
    elif node.type in ("object_pattern", "array_pattern", "rest_pattern", "formal_parameters"):
        for child in node.named_children:
            yield from pattern_names(child)


def parameters(function: Node) -> list[Node]:
    single = function.child_by_field_name("parameter")
    if single is not None:
        return [single]
    group = function.child_by_field_name("parameters")
    return [p for p in group.named_children if p.type != "comment"] if group is not None else []


def callee_of(call: Node) -> Node | None:
    """The function of a call. `await (0, lib.fn)(x)`, which TypeScript writes, is read by the
    grammar as a call of the result of `await(0, lib.fn)`."""
    node = call.child_by_field_name("function")
    if node is not None and node.type == "call_expression" and is_await(node):
        return node.child_by_field_name("arguments").named_children[-1]
    return node


def is_await(node: Node) -> bool:
    """`await (x)` read as the call of a function named await"""
    callee, arguments = (node.child_by_field_name(n) for n in ("function", "arguments"))
    return callee is not None and callee.type == "identifier" and callee.text == b"await" \
        and arguments is not None and bool(arguments.named_children)


def last_name(node: Node | None) -> str:
    """`crypto.createHash` -> createHash"""
    while node is not None and node.type in ("parenthesized_expression", "sequence_expression",
                                             "non_null_expression"):
        node = node.named_children[-1] if node.named_children else None
    if node is None:
        return ""
    if node.type == "member_expression":
        node = node.child_by_field_name("property")
    return text(node) if node is not None and node.type in (
        "identifier", "property_identifier", "private_property_identifier") else ""


def table_of(function: Node) -> str:
    """`const actions = { seal(x) {...} }`: the name that `actions[kind](x)` goes through."""
    node = function if function.type == "method_definition" else function.parent
    if node is None or node.type not in ("method_definition", "pair") or node.parent is None \
            or node.parent.type != "object" or node.parent.parent is None:
        return ""
    holder = node.parent.parent
    if holder.type == "as_expression":
        holder = holder.parent
    return last_name(holder.child_by_field_name("name") or holder.child_by_field_name("left")
                     or holder.child_by_field_name("property"))


def function_name(node: Node) -> str:
    name = node.child_by_field_name("name")
    if name is not None:
        return text(name).strip("'\"")
    parent = node.parent
    while parent is not None and parent.type in ("parenthesized_expression", "as_expression",
                                                 "await_expression"):
        parent = parent.parent
    if parent is None:
        return ""
    if parent.type == "variable_declarator":
        return text(parent.child_by_field_name("name"))
    if parent.type == "pair":
        return text(parent.child_by_field_name("key")).strip("'\"")
    if parent.type == "assignment_expression":
        return last_name(parent.child_by_field_name("left"))
    if parent.type in ("field_definition", "public_field_definition"):
        return text(parent.child_by_field_name("property") or parent.child_by_field_name("name"))
    return ""


class Program:
    def __init__(self) -> None:
        self.modules: dict[str, Module] = {}
        self.nodes = 0
        self.skipped: dict[str, int] = {"vendored": 0, "built": 0, "minified": 0,
                                        "declarations": 0}
        self._stems: dict[str, list[str]] = {}
        self._paths: set[str] = set()

    # ------------------------------------------------------------------ choosing files
    def choose(self, files: list[tuple[str, str]]) -> list[tuple[str, str]]:
        """Leaves out installed packages, minified bundles, type declarations, and compiled output
        whose source is in the same upload."""
        paths = {p.replace("\\", "/") for p, _ in files}
        sources = {re.sub(r"\.[^./]+$", "", posixpath.basename(p)) for p in paths
                   if re.search(r"(?:^|/)src/", p) and not _VENDORED.search(p)}
        chosen, compiled = [], set()
        for path, source in files:
            name = path.replace("\\", "/")
            if _VENDORED.search(name):
                self.skipped["vendored"] += 1
                continue
            if _DECLARES.search(name):  # types only, no code
                self.skipped["declarations"] += 1
                continue
            if _MINIFIED.search(name) or self._dense(source):
                self.skipped["minified"] += 1
                continue
            stem = re.sub(r"\.[^./]+$", "", posixpath.basename(name))
            if _BUILT.search(name) and not re.search(r"(?:^|/)src/", name):
                if stem in sources and re.search(r"\.[cm]?js$", name):
                    self.skipped["built"] += 1
                    continue
                key = (re.sub(r"\s+", "", source))
                if key in compiled:  # the same file shipped once per module system
                    self.skipped["built"] += 1
                    continue
                compiled.add(key)
            chosen.append((path, source))
        return chosen

    @staticmethod
    def _dense(source: str) -> bool:
        lines = source.splitlines() or [""]
        if re.match(r"[!(\s]*function\s*\w*\(\)\s*\{function r\(e,n,t\)", source[:200]) or \
                "Cannot find module '\"+" in source[:600]:  # everything browserify put together
            return True
        return len(source) > 5_000 and (len(source) / len(lines) > 400 or sum(
            len(line) for line in lines if len(line) > LONG_LINE) > len(source) * 0.6)

    # ------------------------------------------------------------------ reading
    def add(self, path: str, source: str) -> int | None:
        """Parses one file. Returns the line of the first syntax error, if any."""
        data = source.encode("utf-8")
        name = path.replace("\\", "/")
        typed = re.search(r"\.[cm]?ts$", name)
        root = Parser(_TS if typed else _TSX if name.endswith(".tsx") else _JS).parse(data).root_node
        if root.has_error and not typed and not name.endswith(".tsx"):
            other = Parser(_TSX).parse(data).root_node  # Flow annotations
            root = root if other.has_error else other
        module = Module(name, root, source)
        module.uses_library = _LIBRARY.search(source) is not None
        self.nodes += root.descendant_count
        self.modules[name] = module
        self._paths.add(name)
        self._stems.setdefault(re.sub(r"\.[^./]+$", "", posixpath.basename(name)), []).append(name)
        if not root.has_error:
            return None
        bad = next((n for n in walk(root) if n.type == "ERROR" or n.is_missing), None)
        return (bad.start_point[0] if bad is not None else 0) + 1

    def link(self) -> None:
        for module in self.modules.values():
            self._study(module)

    def _study(self, module: Module) -> None:
        for node in walk(module.root):
            kind = node.type
            if kind == "string" and node.parent is not None and (
                    node.parent.type in ("import_statement", "export_statement",
                                         "import_require_clause")
                    or node.parent.type == "arguments"
                    and text(node.parent.parent.child_by_field_name("function"))
                    in ("require", "import")):
                target = self.resolve(text(node)[1:-1], module.path)
                if target:
                    module.imports.add(target)
            elif kind == "variable_declarator":
                if last_name(node.child_by_field_name("value")) in SINKS:
                    module.aliases.add(text(node.child_by_field_name("name")))
            elif kind == "pair_pattern" and text(node.child_by_field_name("key")) in SINKS:
                module.aliases.update(pattern_names(node.child_by_field_name("value")))
            elif kind == "import_specifier" and text(node.child_by_field_name("name")) in SINKS:
                module.aliases.add(text(node.child_by_field_name("alias")))
            if kind in FUNCTIONS:
                self._writes(module, node)
        module.aliases.discard("")

    @staticmethod
    def _writes(module: Module, function: Node) -> None:
        declared: set[str] = set()
        for parameter in parameters(function):
            declared.update(pattern_names(parameter))
        written: set[str] = set()
        constructor = text(function.child_by_field_name("name")) == "constructor"
        for node in walk(function, into=False):
            target = None
            if node.type == "variable_declarator":
                declared.update(pattern_names(node.child_by_field_name("name")))
            elif node.type in ("function_declaration", "class_declaration") and node is not function:
                declared.add(text(node.child_by_field_name("name")))
            elif node.type in ("assignment_expression", "augmented_assignment_expression"):
                target = node.child_by_field_name("left")
            elif node.type == "update_expression":
                target = node.child_by_field_name("argument")
            elif node.type == "for_in_statement" and node.child_by_field_name("kind") is not None:
                declared.update(pattern_names(node.child_by_field_name("left")))
            elif node.type == "call_expression":
                callee = callee_of(node)
                name = last_name(callee)
                args = node.child_by_field_name("arguments")
                if callee is not None and callee.type == "member_expression" and (
                        FILLS_ITS_OBJECT.match(name) or name in ("set", "copy", "push", "splice")):
                    target = callee.child_by_field_name("object")
                elif name in ("randomFillSync", "randomFill", "getRandomValues", "sodium_increment",
                              "randombytes_buf") and args is not None and args.named_children:
                    target = args.named_children[0]
            if target is None:
                continue
            while target.type in ("subscript_expression", "parenthesized_expression",
                                  "non_null_expression"):
                target = target.named_children[0]
            if target.type == "member_expression":
                prop = target.child_by_field_name("property")
                if not (constructor and target.child_by_field_name("object").type == "this"):
                    module.written.add(text(prop))
            else:
                written.update(pattern_names(target))
        module.shared |= written - declared

    # ------------------------------------------------------------------ imports
    def resolve(self, name: str, importer: str) -> str | None:
        if name.startswith("."):
            base = posixpath.normpath(posixpath.join(posixpath.dirname(importer), name))
            return self._file(base)
        alias = re.match(r"(?:@/|~/|src/|@src/|#)(.+)$", name)
        if alias:
            tail = alias[1]
            stem = re.sub(r"\.[^./]+$", "", posixpath.basename(tail))
            hits = [p for p in [*self._stems.get(stem, ()), *self._stems.get("index", ())]
                    if re.sub(r"(?:/index)?\.[^./]+$", "", p).endswith("/" + tail)]
            return hits[0] if len(hits) == 1 else None
        return None

    def _file(self, base: str) -> str | None:
        if base in self._paths:
            return base
        bare = re.sub(r"\.[cm]?jsx?$", "", base)  # TypeScript imports "./x.js" for x.ts
        for stem in (base, bare, posixpath.join(base, "index")):
            for suffix in SUFFIXES:
                if stem + suffix in self._paths:
                    return stem + suffix
        return None

    # ------------------------------------------------------------------ what can matter
    def relevant(self) -> tuple[set[int], set[int], list[str], set[str]]:
        """(functions that can reach a sink, functions that hold one, modules to run, called)"""
        functions: list[tuple[Node, str, set[str], bool]] = []
        top: dict[str, tuple[set[str], bool]] = {}
        called: set[str] = set()
        for module in self.modules.values():
            sinks = SINKS | module.aliases
            root = set()
            stack: list[tuple[Node, tuple[set[str], ...]]] = [(module.root, (root,))]
            inside: list[tuple[Node, set[str]]] = []
            while stack:
                node, around = stack.pop()
                if node.type in FUNCTIONS:
                    names: set[str] = set()
                    inside.append((node, names))
                    around = (*around, names)
                elif node.type in ("call_expression", "new_expression"):
                    callee = callee_of(node) or node.child_by_field_name("constructor")
                    name = last_name(callee)
                    if callee is not None and callee.type == "subscript_expression":
                        name = last_name(callee.child_by_field_name("object")) + "[]"
                    for names in around:
                        names.add(name)
                stack.extend((child, around) for child in node.named_children)
            top[module.path] = root, module.uses_library and bool(root & sinks)
            called |= root
            functions += [(node, function_name(node), names,
                           module.uses_library and bool(names & sinks)) for node, names in inside]
        hot_names, hot = set(), set()
        changed = True
        while changed:
            changed = False
            for node, name, names, direct in functions:
                if node.id not in hot and (direct or names & hot_names):
                    hot.add(node.id)
                    changed = True
                    if name and name not in hot_names and name not in _COMMON:
                        hot_names.add(name)
                    if table_of(node):
                        hot_names.add(table_of(node) + "[]")
        modules = [p for p, (names, direct) in top.items() if direct or names & hot_names
                   or self.modules[p].uses_library]
        return hot, {n.id for n, _, _, direct in functions if direct}, modules, called


_COMMON = {"then", "map", "forEach", "get", "set", "on", "run", "init", "constructor", "handler",
           "default", "toString", "call", "apply", "exports", "push", "filter", "find", "use"}
