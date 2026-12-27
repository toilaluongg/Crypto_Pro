from __future__ import annotations

import ast
import hashlib
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace
from enum import StrEnum
from functools import lru_cache
from itertools import islice
from pathlib import PurePosixPath
from typing import ClassVar

from .models import Confidence, Finding, FindingStatus, Location
from .py_counter import CounterNonces
from .py_policy import PolicyChecks
from .py_protocol import ProtocolChecks
from .rules import RULES
from .source_facts import annotate


class Provenance(StrEnum):
    UNKNOWN = "unknown"
    LITERAL = "literal"
    CONSTANT = "constant"
    SECURE_RANDOM = "secure_random"
    WEAK_RANDOM = "weak_random"
    TIME_DERIVED = "time_derived"
    COUNTER = "counter"
    EXTERNAL = "external"
    DERIVED = "derived"


@dataclass(frozen=True)
class AbstractValue:
    provenance: Provenance
    byte_length: int | None = None
    origin: str | None = None


UNKNOWN = AbstractValue(Provenance.UNKNOWN)


@dataclass
class ObjectState:
    api: str
    key: AbstractValue
    nonce: AbstractValue = UNKNOWN
    line: int = 1
    decrypted_line: int | None = None
    verified: bool = False
    key_ref: str = ""


STATIC_KINDS = {Provenance.LITERAL, Provenance.CONSTANT, Provenance.WEAK_RANDOM,
                Provenance.TIME_DERIVED, Provenance.SECURE_RANDOM}


@dataclass
class FunctionSummary:
    """What a helper/wrapper does with its inputs, computed once per function."""

    name: str
    params: tuple[str, ...] = ()
    returns: AbstractValue = UNKNOWN
    nonce_params: frozenset[str] = frozenset()
    key_params: frozenset[str] = frozenset()
    mac_params: frozenset[str] = frozenset()  # keys of HMAC, CMAC, Poly1305, keyed BLAKE2
    returns_items: tuple[AbstractValue, ...] | None = None  # `return a, b`, element-wise
    raises: bool = False  # ends by raising, e.g. a shared error handler
    returns_param: str = ""  # hands back this parameter, perhaps cut or re-encoded
    returns_map: tuple[tuple[object, AbstractValue], ...] = ()  # `return {"cek": ...}`
    var_kw: bool = False
    dispatch: str = ""  # "class_hierarchy" when resolved over every implementation
    abstract: bool = False  # body is only a docstring / pass / ... / raise NotImplementedError


FAILURE = re.compile(r"(?:^|_)(?:fail|failed|failure|invalid|error|bad|tampered)(?:$|_)",
                     re.IGNORECASE)


def _predictable(value: AbstractValue) -> bool:
    return value.byte_length != 0 and value.provenance in {
        Provenance.LITERAL, Provenance.CONSTANT, Provenance.WEAK_RANDOM, Provenance.TIME_DERIVED}


def _either(values: list[AbstractValue]) -> AbstractValue:
    """What one of several alternatives may be (`iv or X`, `A if c else B`, if/else branches). A
    predictable alternative is a flaw on its own path; a parameter keeps its identity next to a
    secure fallback, so that callers which do pass it are checked."""
    hit = next((v for v in values if _predictable(v)), None)
    if hit is not None:
        kind = (Provenance.CONSTANT if hit.provenance == Provenance.LITERAL else hit.provenance)
        weak = kind in {Provenance.WEAK_RANDOM, Provenance.TIME_DERIVED}
        return AbstractValue(kind, hit.byte_length, "fallback" if weak else hit.origin)
    outer = {v for v in values if v.provenance == Provenance.EXTERNAL}
    rest = [v for v in values if v.provenance != Provenance.EXTERNAL]
    if len(outer) == 1 and all(v.provenance == Provenance.SECURE_RANDOM or v.origin == "none"
                               or v.byte_length == 0 for v in rest):
        return outer.pop()
    return UNKNOWN


def _asks_missing(test: ast.expr) -> bool:
    """`not self.key`, `self.key is None`, `len(self.key) == 0`: the branch runs without a value."""
    return any((isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not))
               or (isinstance(n, ast.Compare) and isinstance(n.ops[0], (ast.Is, ast.Eq, ast.Lt)))
               for n in ast.walk(test))


def _missing(statements: list[ast.stmt]) -> bool:
    """`if key is None: self.ready["key"] = False; key = zeros`: a placeholder marked as missing."""
    return any(isinstance(s, ast.Assign) and isinstance(s.value, ast.Constant)
               and s.value.value is False for s in statements)


def _targets(statements: list[ast.stmt], deep: bool = False) -> set[str]:
    """`x` and `self.x` assigned by these statements."""
    found: set[str] = set()
    for stmt in statements:
        for node in ast.walk(stmt) if deep else (stmt,):
            for target in (node.targets if isinstance(node, ast.Assign) else ()):
                if isinstance(target, ast.Name):
                    found.add(target.id)
                elif (isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                      and target.value.id == "self"):
                    found.add(f"self.{target.attr}")
    return found


def _is_abstract(node: ast.AST) -> bool:
    body = list(node.body)  # type: ignore[attr-defined]
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        body = body[1:]
    for stmt in body:
        if isinstance(stmt, ast.Pass) or (isinstance(stmt, ast.Expr)
                                          and isinstance(stmt.value, ast.Constant)):
            continue
        if isinstance(stmt, ast.Raise) and stmt.exc is not None and "NotImplementedError" in \
                ast.unparse(stmt.exc):
            continue
        return False
    return True


@dataclass
class ModuleExports:
    module: str
    values: dict[str, AbstractValue]
    functions: dict[str, FunctionSummary]
    methods: dict[str, FunctionSummary] = field(default_factory=dict)  # "Class.method"
    bases: dict[str, tuple[str, ...]] = field(default_factory=dict)  # canonical class -> bases


@lru_cache(maxsize=4096)
def parse_module(source: str, path: str) -> ast.Module:
    """The passes over one upload read the same trees; none of them changes a tree."""
    return ast.parse(source, filename=path)


def _nodes(root: ast.AST, *kinds: type[ast.AST]) -> list:
    """`ast.walk` limited to some node types, remembered on the node: the fixed-point passes ask
    for the same subtree many times."""
    known = root.__dict__.setdefault("_kng_nodes", {})
    if kinds not in known:
        known[kinds] = [n for n in ast.walk(root) if isinstance(n, kinds)]
    return known[kinds]


@lru_cache(maxsize=8192)
def module_name(path: str) -> str:
    parts = list(PurePosixPath(path.replace("\\", "/")).with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def import_index(exports: Iterable[ModuleExports]) -> dict[str, tuple[str, object]]:
    """Map every importable dotted name (any module-path suffix) to its canonical name + value."""
    index: dict[str, tuple[str, object]] = {}
    by_method: dict[str, list[FunctionSummary]] = {}
    by_class: dict[str, set[str]] = {}
    for item in exports:
        pieces = item.module.split(".")
        suffixes = {".".join(pieces[i:]) for i in range(len(pieces))} if item.module else set()
        for kind in (item.values, item.functions, item.methods):
            for name, value in kind.items():
                canonical = f"{item.module}.{name}"
                for suffix in suffixes:
                    index.setdefault(f"{suffix}.{name}", (canonical, value))
        for name, summary in item.methods.items():
            by_method.setdefault(name.rsplit(".", 1)[1], []).append(summary)
        for canonical, bases in item.bases.items():
            index[f"@bases.{canonical}"] = (canonical, bases)
            by_class.setdefault(canonical.rsplit(".", 1)[-1], set()).add(canonical)
    # class-hierarchy analysis over the uploaded code (closed world): every implementation of a
    # method name, and short class names that are unique (re-exported base classes)
    for method, summaries in by_method.items():
        distinct = {(s.params, s.returns, s.nonce_params, s.key_params, s.returns_param,
                     s.returns_map, s.raises): s
                    for s in summaries if not s.abstract}  # hundreds of `to_dict` say the same
        index[f"@method.{method}"] = ("class_hierarchy", tuple(distinct.values()))
    for short, names in by_class.items():
        if len(names) == 1:
            index[f"@class.{short}"] = (next(iter(names)), None)
    return index


class CryptoAnalyzer:
    version = "0.4.0"

    KEY_CONSTRUCTORS: ClassVar[set[str]] = {
        "cryptography.hazmat.primitives.ciphers.aead.AESGCM",
        "cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305",
        "AESGCM",
        "ChaCha20Poly1305",
    }
    SECURE_RANDOM_APIS: ClassVar[set[str]] = {
        "os.urandom",
        "secrets.token_bytes",
        "cryptography.hazmat.primitives.ciphers.aead.AESGCM.generate_key",
        "cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305.generate_key",
        "AESGCM.generate_key",
        "ChaCha20Poly1305.generate_key",
        "Crypto.Random.get_random_bytes",
        "get_random_bytes",
    }
    WEAK_RANDOM_PREFIXES: ClassVar[tuple[str, ...]] = ("random.", "numpy.random.")
    TIME_APIS: ClassVar[set[str]] = {"time.time", "time.time_ns", "datetime.datetime.now"}

    def analyze(self, source: str, path: str, scan_id: str,
                imports: dict[str, tuple[str, object]] | None = None,
                purposes: dict[str, set[str]] | None = None) -> list[Finding]:
        """Analyse one file. `imports` (from import_index) resolves names imported from the other
        uploaded files; `purposes` is shared across files so a key used to encrypt in one file and
        sign in another is still seen as one key."""
        tree = parse_module(source, path)
        state = self._prepare(tree, path, scan_id, imports, silent=False)
        if purposes is not None:
            state.key_purposes = purposes
        self._walk_statements(tree.body, state, in_loop=False, module_level=True)
        self._policy(tree, state)
        state.finish()
        return annotate(tree, path, self._without_repeats(state.findings), source)

    HEURISTIC: ClassVar[set[str]] = {"KEY_LITERAL_ASSIGNED", "NONCE_LITERAL_ASSIGNED",
                                     "GENERATOR_RETURNS_FIXED_VALUE"}

    @classmethod
    def _without_repeats(cls, findings: list[Finding]) -> list[Finding]:
        """A value followed to the cipher says more than its name: the name-based finding for the
        same line, helper or attribute is dropped."""
        def guessed(finding: Finding) -> bool:
            return bool(cls.HEURISTIC & set(finding.evidence.get("reason_codes") or ()))
        proven = [f for f in findings if not guessed(f)]
        lines = {(f.rule_id, f.location.line) for f in proven}
        sources = {str(f.evidence.get(k, "")).rsplit(".", 1)[-1]
                   for f in proven for k in ("returned_by", "attribute")} - {""}
        kept: list[Finding] = []
        for finding in findings:
            if guessed(finding):
                named = str(finding.evidence.get("name") or finding.evidence.get("api") or "")
                short = named.rsplit(".", 1)[-1].removesuffix("()")
                if (finding.rule_id, finding.location.line) in lines or (
                        short in sources and ("." in named or named.endswith("()"))):
                    continue
            kept.append(finding)
        return kept

    @staticmethod
    def _policy(tree: ast.Module, state: _AnalysisState) -> None:
        checks = PolicyChecks(tree, state.qualname)
        proven = {f.location.line for f in state.findings if f.rule_id == "KN001"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                def check_key(value: ast.expr | None, api: str, node: ast.Call = node) -> None:
                    if (value is not None and not state.is_test_file()
                            and node.lineno not in proven
                            and not (api.startswith("hmac.") and (
                                                            CryptoAnalyzer._labels(value, node)
                                                            or any(CryptoAnalyzer._label_text(
                                                                getattr(v, "value", None))
                                                                for v in checks.index.values(value))
                                                            ))
                            and checks.constant_bytes(value)):
                        state.report("KN001", node, {"api": api, "source_kind": "constant",
                                                     "reason_codes": ["KEY_STATIC_VALUE"]})
                checks.call(node, state.report, check_key)
        for rule_id, node, evidence in ProtocolChecks(checks).find():
            state.report(rule_id, node, evidence, status=FindingStatus.NEEDS_REVIEW)
        if not state.is_test_file():
            for sink, evidence in CounterNonces(tree, checks.index, state.qualname).find():
                state.report("KN036", sink, evidence)
        known = [f.location.line for f in state.findings if f.rule_id == "KN002"]
        for value, api in checks.weak_secrets():
            home = checks.index.scope(value)
            first, last = getattr(home, "lineno", 1), getattr(home, "end_lineno", None) or 10**9
            if not any(first <= line <= last for line in known):  # already reported at its use
                state.report("KN002", value, {"api": api, "source_kind": "weak_random",
                                              "reason_codes": ["SECURITY_VALUE_WEAK_SOURCE"]},
                             Confidence.MEDIUM)

    def summarize(self, source: str, path: str,
                  imports: dict[str, tuple[str, object]] | None = None) -> ModuleExports:
        """Module-level constants/random values and function summaries other files can import."""
        tree = parse_module(source, path)
        state = self._prepare(tree, path, "summary", imports, silent=True)
        self._walk_statements(tree.body, state, in_loop=False, module_level=True)
        values = {name: value for name, value in state.values.items()
                  if name in state.module_assigned and value.provenance in STATIC_KINDS}
        local = {name: s for name, s in state.summaries.items() if "." not in name}
        module = module_name(path)
        methods = {name: s for name, s in state.summaries.items()
                   if name.count(".") == 1 and name.split(".")[0] in state.class_bases}
        bases = {f"{module}.{cls}": tuple(f"{module}.{b}" if b in state.class_bases else b
                                          for b in found)
                 for cls, found in state.class_bases.items()}
        return ModuleExports(module, values, local, methods, bases)

    def _prepare(self, tree: ast.Module, path: str, scan_id: str,
                 imports: dict[str, tuple[str, object]] | None, *, silent: bool) -> _AnalysisState:
        package = module_name(path).split(".")
        if PurePosixPath(path.replace("\\", "/")).name != "__init__.py":
            package = package[:-1]
        aliases = self._aliases(tree, package, imports or {})
        state = _AnalysisState(path, scan_id, aliases, silent=silent)
        state.imports = imports or {}
        self._collect_classes(tree.body, state)
        for local, qualified in aliases.items():
            hit = (imports or {}).get(qualified)
            if hit is None:
                continue
            canonical, value = hit
            if isinstance(value, FunctionSummary):
                state.summaries[qualified] = value
            elif isinstance(value, AbstractValue):
                kind = (Provenance.CONSTANT if value.provenance == Provenance.LITERAL
                        else value.provenance)
                state.values[local] = AbstractValue(kind, value.byte_length, f"import:{canonical}")
                state.imported[local] = canonical
        self._compute_summaries(tree.body, state)
        return state

    def _function_nodes(self, body: Iterable[ast.stmt]) -> list[tuple[str, ast.AST]]:
        found: list[tuple[str, ast.AST]] = []
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found.append((node.name, node))
            elif isinstance(node, ast.ClassDef):
                found.extend((f"{node.name}.{name}", fn) for name, fn in
                             self._function_nodes(node.body))
        return found

    def _collect_classes(self, body: Iterable[ast.stmt], state: _AnalysisState) -> None:
        for node in body:
            if isinstance(node, ast.ClassDef):
                state.class_bases[node.name] = tuple(
                    state.qualname(b) for b in node.bases if state.qualname(b))

    def _class_attributes(self, node: ast.ClassDef, state: _AnalysisState) -> None:
        """`self.x = ...` in any method and `x = ...` in the class body. An attribute is static only
        if every assignment to it is static of one kind; anything else makes it unknown."""
        seen: dict[str, list[AbstractValue]] = {}
        objects: dict[str, set[str]] = {}
        items: dict[tuple[str, object], list[AbstractValue]] = {}
        opaque: set[str] = set()  # containers assigned something other than a dict literal
        choices: dict[str, list[AbstractValue]] = {}  # set in both branches of one if/else

        def self_attr(target: ast.expr) -> str | None:
            if (isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                    and target.value.id in {"self", "cls"}):
                return target.attr
            return None
        for item in node.body:
            if isinstance(item, (ast.Assign, ast.AnnAssign)) and item.value is not None:
                targets = item.targets if isinstance(item, ast.Assign) else [item.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        seen.setdefault(target.id, []).append(self._eval(item.value, state))
        for _, fn in self._function_nodes(node.body):
            if "." in _:
                continue
            scope = state.child_scope(scope=f"{node.name}.{_}", prefix=f"{node.name}.",
                                      silent=True)
            self._seed_params(fn, scope, state, for_summary=True)
            names = {t.id for a in _nodes(fn, ast.Assign) for t in a.targets
                     if isinstance(t, ast.Name)}
            if any(isinstance(a.value, ast.Name) and a.value.id in names
                   and any(self_attr(t) for t in a.targets) for a in _nodes(fn, ast.Assign)):
                self._walk_statements(fn.body, scope, in_loop=False, module_level=False)
            both = {name.removeprefix("self.") for branch in _nodes(fn, ast.If) if branch.orelse
                    for name in _targets(branch.body) & _targets(branch.orelse, deep=True)
                    if name.startswith("self.")}
            # `if not self._key: self._key = FIXED`
            fallback = {id(s) for branch in _nodes(fn, ast.If) if _asks_missing(branch.test)
                        for s in branch.body
                        if isinstance(s, ast.Assign) and {self_attr(t) for t in s.targets}
                        & {self_attr(x) for x in _nodes(branch.test, ast.Attribute)} - {None}}
            defaults = self._static_defaults(fn, state) if _ == "__init__" else {}
            for item in _nodes(fn, ast.Call, ast.Assign, ast.AnnAssign, ast.AugAssign):
                if (isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute)
                        and item.func.attr in self.MUTATORS and self_attr(item.func.value)):
                    opaque.add(self_attr(item.func.value) or "")
                pairs: list[tuple[ast.expr, ast.expr]] = []
                if isinstance(item, ast.Assign):
                    pairs = [(t, item.value) for t in item.targets]
                elif isinstance(item, (ast.AnnAssign, ast.AugAssign)) and item.value is not None:
                    pairs = [(item.target, item.value)]
                for target, value in pairs:
                    if (isinstance(target, ast.Subscript) and self_attr(target.value)
                            and isinstance(target.slice, ast.Constant)
                            and isinstance(target.slice.value, (str, int))):
                        items.setdefault((self_attr(target.value) or "", target.slice.value),
                                         []).append(UNKNOWN if isinstance(item, ast.AugAssign)
                                                    else self._eval(value, scope))
                        continue
                    if isinstance(target, ast.Subscript) and self_attr(target.value):
                        opaque.add(self_attr(target.value) or "")  # non-constant index
                        continue
                    if self_attr(target):
                        if isinstance(value, ast.Dict):
                            for key, entry in zip(value.keys, value.values, strict=True):
                                if isinstance(key, ast.Constant) and isinstance(
                                        key.value, (str, int)):
                                    items.setdefault((target.attr, key.value), []).append(
                                        self._eval(entry, scope))
                                else:
                                    opaque.add(target.attr)
                        else:
                            opaque.add(target.attr)
                    if (isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                            and target.value.id in {"self", "cls"}):
                        evaluated = (UNKNOWN if isinstance(item, ast.AugAssign)
                                     else self._eval(value, scope))
                        if self.WIPES.search(_) and evaluated.provenance in STATIC_KINDS:
                            continue  # `destroy()` overwrites the key with zeros
                        seen.setdefault(target.attr, []).append(evaluated)
                        if isinstance(value, ast.Name) and value.id in defaults:
                            choices.setdefault(target.attr, []).append(defaults[value.id])
                        if target.attr in both or id(item) in fallback:
                            choices.setdefault(target.attr, []).append(evaluated)
                        if isinstance(value, ast.Call) and self._is_key_constructor(
                                scope.qualname(value.func)):
                            objects.setdefault(target.attr, set()).add(
                                scope.qualname(value.func))
                        else:
                            objects.setdefault(target.attr, set()).add("")
        for attr, values in seen.items():
            joined = self._join_returns(f"{node.name}.{attr}", values)
            if joined.provenance not in STATIC_KINDS and attr in choices:
                joined = _either(choices[attr])
            if joined.provenance in STATIC_KINDS:
                state.attr_values[f"{node.name}.{attr}"] = AbstractValue(
                    joined.provenance, joined.byte_length, f"attr:{node.name}.{attr}")
        for (attr, key), values in items.items():
            joined = self._join_returns(f"{node.name}.{attr}", values)
            if attr not in opaque and joined.provenance in STATIC_KINDS:
                state.attr_values[f"{node.name}.{attr}[{key!r}]"] = AbstractValue(
                    joined.provenance, joined.byte_length, f"attr:{node.name}.{attr}[{key!r}]")
        for attr, apis in objects.items():
            if len(apis) == 1 and "" not in apis:
                state.attr_objects[f"{node.name}.{attr}"] = next(iter(apis))

    def _compute_summaries(self, body: list[ast.stmt], state: _AnalysisState) -> None:
        for node in body:
            if isinstance(node, ast.ClassDef):
                self._class_attributes(node, state)
        functions = self._function_nodes(body)
        for _ in range(3):  # helpers calling helpers: iterate to a fixed point (bounded)
            changed = False
            for name, node in functions:
                child = state.child_scope(scope=name, silent=True)
                params = self._seed_params(node, child, state, for_summary=True)
                child.returns = []
                child.return_items = []
                child.return_maps = []
                child.sinks = {"nonce": set(), "key": set(), "mac": set()}
                self._walk_statements(node.body, child, in_loop=False, module_level=False)
                summary = FunctionSummary(
                    name=name, params=params, returns=self._function_returns(name, child.returns),
                    returns_param=self._returned_param(child.returns, params),
                    returns_map=self._returned_map(name, child.return_maps),
                    var_kw=node.args.kwarg is not None,
                    raises=isinstance(node.body[-1], ast.Raise),
                    returns_items=self._join_items(name, child.return_items),
                    nonce_params=frozenset(child.sinks["nonce"]),
                    key_params=frozenset(child.sinks["key"]),
                    mac_params=frozenset(child.sinks["mac"] - child.sinks["key"]), abstract=_is_abstract(node))
                if state.summaries.get(name) != summary:
                    state.summaries[name] = summary
                    changed = True
            changed = self._constructor_sinks(functions, state) or changed
            if not changed:
                break

    @classmethod
    def _function_returns(cls, name: str, returns: list[AbstractValue]) -> AbstractValue:
        """`if iv: return iv` followed by `return CONSTANT` is constant for callers without one."""
        joined = cls._join_returns(name, returns)
        fixed = [r for r in returns if _predictable(r) and (r.byte_length or 8) >= 8]
        if (joined.provenance not in STATIC_KINDS and fixed and all(
                r in fixed or r.provenance == Provenance.EXTERNAL or r.origin == "none"
                for r in returns)):
            return replace(_either(fixed), origin=f"{name}()")
        return joined

    @staticmethod
    def _returned_param(returns: list[AbstractValue], params: tuple[str, ...]) -> str:
        found = _either(returns) if returns else UNKNOWN
        name = (found.origin or "").removeprefix("param:")
        return name if found.provenance == Provenance.EXTERNAL and name in params else ""

    @staticmethod
    def _returned_map(name: str, maps: list[dict[object, AbstractValue] | None]
                      ) -> tuple[tuple[object, AbstractValue], ...]:
        """Entries that are predictable in some returned dict, e.g. `{"cek": cek, "ek": ek}`."""
        found: dict[object, AbstractValue] = {}
        for entries in maps:
            for key, value in (entries or {}).items():
                if _predictable(value):
                    found.setdefault(key, replace(_either([value]), origin=f"{name}()"))
        return tuple(sorted(found.items(), key=lambda kv: repr(kv[0])))

    @staticmethod
    def _constructor_sinks(functions: list[tuple[str, ast.AST]], state: _AnalysisState) -> bool:
        """`def __init__(self, key): self._key = key` and `AESGCM(self._key)` in any method of the
        class (or a base defined here): `key` becomes a key parameter of the constructor, so
        `Box(b'\\x00' * 32)` is checked at the construction site. May-analysis over the methods."""
        changed = False
        for name, node in functions:
            if name.count(".") != 1 or not name.endswith(".__init__"):
                continue
            cls = name.split(".")[0]
            init = state.summaries.get(name)
            if init is None:
                continue
            classes, todo = set(), [cls]
            while todo:
                current = todo.pop()
                if current in classes or current not in state.class_bases:
                    continue
                classes.add(current)
                todo.extend(state.class_bases[current])
            attr_sinks: dict[str, set[str]] = {"key": set(), "nonce": set(), "mac": set()}
            for summary_name, summary in state.summaries.items():
                if summary_name.split(".")[0] not in classes or summary_name.count(".") != 1:
                    continue
                for kind, params in (("key", summary.key_params),
                                     ("nonce", summary.nonce_params),
                                     ("mac", summary.mac_params)):
                    attr_sinks[kind].update(p.removeprefix("self.") for p in params
                                            if p.startswith("self."))
            stored: dict[str, str] = {}
            for item in ast.walk(node):
                if (isinstance(item, ast.Assign) and isinstance(item.value, ast.Name)
                        and item.value.id in init.params):
                    for target in item.targets:
                        if (isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                                and target.value.id == "self"):
                            stored[target.attr] = item.value.id
            extra = {kind: {param for attr, param in stored.items() if attr in attr_sinks[kind]}
                     for kind in attr_sinks}
            updated = replace(init, key_params=init.key_params | extra["key"],
                              nonce_params=init.nonce_params | extra["nonce"],
                              mac_params=init.mac_params | extra["mac"])
            if updated != init:
                state.summaries[name] = updated
                changed = True
        return changed

    @classmethod
    def _join_items(cls, name: str, items: list[tuple[AbstractValue, ...] | None]
                    ) -> tuple[AbstractValue, ...] | None:
        if not items or any(i is None for i in items) or len({len(i) for i in items}) != 1:
            return None
        return tuple(cls._join_returns(name, [i[k] for i in items])  # type: ignore[index]
                     for k in range(len(items[0])))  # type: ignore[arg-type]

    @staticmethod
    def _join_returns(name: str, returns: list[AbstractValue]) -> AbstractValue:
        returns = [r for r in returns if r.origin != "none"]
        if not returns or any(r.provenance not in STATIC_KINDS for r in returns):
            return UNKNOWN
        kinds = {Provenance.CONSTANT if r.provenance == Provenance.LITERAL else r.provenance
                 for r in returns}
        if len(kinds) != 1:
            return UNKNOWN
        lengths = {r.byte_length for r in returns}
        return AbstractValue(kinds.pop(), lengths.pop() if len(lengths) == 1 else None,
                             "label" if {r.origin for r in returns} == {"label"} else f"{name}()")

    def _seed_params(self, node: ast.AST, child: _AnalysisState, state: _AnalysisState, *,
                     for_summary: bool = False) -> tuple[str, ...]:
        args = node.args  # type: ignore[attr-defined]
        positional = [*args.posonlyargs, *args.args]
        for arg in [*positional, *args.kwonlyargs]:
            child.values[arg.arg] = AbstractValue(Provenance.EXTERNAL, origin=f"param:{arg.arg}")
            child.local_names.add(arg.arg)
            if arg.annotation is not None and child.qualname(arg.annotation):
                child.instance_types[arg.arg] = child.qualname(arg.annotation)
        if not for_summary:
            pairs = [*zip(positional[len(positional) - len(args.defaults):], args.defaults,
                          strict=True),
                     *((a, d) for a, d in zip(args.kwonlyargs, args.kw_defaults, strict=True)
                       if d is not None)]
            for arg, default in pairs:
                if isinstance(default, ast.Constant) and not isinstance(default.value,
                                                                        (bytes, str)):
                    continue
                value = self._eval(default, state)
                if value.provenance == Provenance.SECURE_RANDOM and isinstance(default, ast.Call):
                    # evaluated once, when the function is defined: every call shares the value
                    child.values[arg.arg] = replace(value, origin=f"once:{arg.arg}")
                if value.provenance in {Provenance.LITERAL, Provenance.CONSTANT} \
                        and value.byte_length != 0:  # `iv=""` means "not given"
                    child.values[arg.arg] = AbstractValue(Provenance.CONSTANT, value.byte_length,
                                                          f"default:{arg.arg}")
        names = tuple(a.arg for a in positional)
        return names[1:] if names[:1] in {("self",), ("cls",)} else names

    def _field_factories(self, node: ast.ClassDef, state: _AnalysisState) -> None:
        """`nonce: bytes = Field(default_factory=lambda: FIXED)` in a dataclass or pydantic model:
        every object made without a nonce gets the same one."""
        for item in node.body:
            if not (isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name)
                    and isinstance(item.value, ast.Call)):
                continue
            made = next((k.value.body for k in item.value.keywords if k.arg == "default_factory"
                         and isinstance(k.value, ast.Lambda)), None)
            if made is not None and self._fixed_secret(item.target.id, made) and not (
                    state.silent or state.in_test() or state.is_test_file()):
                state.report_fixed(item.target.id, made, item.target)

    def _static_defaults(self, fn: ast.AST, state: _AnalysisState) -> dict[str, AbstractValue]:
        """`def __init__(self, key=FIXED)`: what the object holds when the caller gives no key."""
        scope = state.child_scope(silent=True)
        self._seed_params(fn, scope, state)
        return {name: value for name, value in scope.values.items()
                if (value.origin or "").startswith("default:")}

    def _aliases(self, tree: ast.AST, package: list[str],
                 imports: dict[str, tuple[str, object]]) -> dict[str, str]:
        aliases: dict[str, str] = {}
        # `except ImportError: from random import ...` is a fallback, not what normally runs
        fallback = {n for t in _nodes(tree, ast.Try, ast.Import, ast.ImportFrom)
                    if isinstance(t, ast.Try) for h in t.handlers for n in ast.walk(h)}
        found = _nodes(tree, ast.Try, ast.Import, ast.ImportFrom)
        for node in sorted(found, key=lambda n: n not in fallback):
            if isinstance(node, ast.Import):
                for item in node.names:
                    aliases[item.asname or item.name.split(".")[0]] = item.name
            elif isinstance(node, ast.ImportFrom):
                home = package[:len(package) - node.level + 1] if node.level else []
                for item in node.names:
                    # `from . import crypto` / `from ..core import seal`: the name inside the upload
                    full = ".".join([*home, *([node.module] if node.module else []), item.name])
                    known = full if node.module is None or full in imports else ""
                    aliases[item.asname or item.name] = known or f"{node.module}.{item.name}"
        for node in _nodes(tree, ast.Assign):
            # `random = random.SystemRandom()`, as Django does: the name now reads the OS source
            if (isinstance(node.value, ast.Call) and ast.unparse(node.value.func) in (
                    "random.SystemRandom", "SystemRandom")
                    and any(isinstance(t, ast.Name) and t.id == "random" for t in node.targets)):
                aliases["random"] = "secrets.SystemRandom()"
        return aliases

    DEBUG = re.compile(r"(?<!not )\b(?:\w+[._])?(?:debug|dry_?run|testing|test|mock|simulate|dummy|probe)\b",
                       re.IGNORECASE)

    # nothing is protected with the value: the output is only measured
    REHEARSAL = re.compile(r"^(?:\w+\.)*(?:dry_?run|simulate|estimate)$", re.IGNORECASE)

    @staticmethod
    def _absent(test: ast.expr) -> str:
        """`self._key` in `not self._key` and `self._key is None`."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return ast.unparse(test.operand)
        if (isinstance(test, ast.Compare) and isinstance(test.ops[0], ast.Is)
                and isinstance(test.comparators[0], ast.Constant)):
            return ast.unparse(test.left)
        return ""

    def _walk_branches(self, node: ast.If, state: _AnalysisState, *, in_loop: bool) -> None:
        """Each branch starts from the values before the `if`; afterwards a value that is fixed on
        one path stays fixed, since that path is a flaw of its own."""
        before = dict(state.values)
        noted = dict(state.literal_keys)
        outer, state.guarded = state.guarded, self._absent(node.test) or state.guarded
        debugging = state.debugging
        state.debugging = debugging or bool(self.DEBUG.search(ast.unparse(node.test)))
        self._walk_statements(node.body, state, in_loop=in_loop, module_level=False)
        state.guarded, state.debugging = outer, debugging
        if _missing(node.body) or self.REHEARSAL.search(ast.unparse(node.test)):
            for name in _targets(node.body):
                state.values.pop(name, None)
                state.literal_keys.pop(name, None)
        then, state.values = state.values, dict(before)
        first_notes, state.literal_keys = state.literal_keys, dict(noted)
        if isinstance(node.body[-1], (ast.Return, ast.Raise, ast.Continue, ast.Break)):
            # this path ends here: a later assignment does not replace what it used
            state.settled += [(k, v) for k, v in first_notes.items() if noted.get(k) is not v]
        self._walk_statements(node.orelse, state, in_loop=in_loop, module_level=False)
        state.literal_keys = {
            k: v for k, v in [*first_notes.items(), *state.literal_keys.items()]
            if noted.get(k) is not v or (k in first_notes and k in state.literal_keys)}
        other, state.values = state.values, then
        for name, value in other.items():
            old = before.get(name)
            if value is old:
                continue
            first = then.get(name)
            if first is None or first is old or not _predictable(first):
                then[name] = value
        for name, value in list(then.items()):
            old = before.get(name)
            if old is None or value is old or other.get(name) is not old:
                continue
            if old.provenance == Provenance.EXTERNAL and value.provenance == \
                    Provenance.SECURE_RANDOM:
                then[name] = old  # `if iv is None: iv = os.urandom(12)`: callers may pass one
            elif (value.provenance == Provenance.EXTERNAL and _predictable(old)
                    and (old.byte_length or 8) >= 8):
                then[name] = _either([old])  # `iv = FIXED; if given: iv = given`

    def _walk_statements(
        self,
        statements: Iterable[ast.stmt],
        state: _AnalysisState,
        *,
        in_loop: bool,
        module_level: bool,
    ) -> None:
        for node in statements:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                child = state.child_scope(scope=f"{state.scope_prefix}{node.name}")
                self._seed_params(node, child, state)
                child.function_tails.update(self._tails(node.body))
                self._walk_statements(node.body, child, in_loop=False, module_level=False)
                child.finish()
                state.merge_findings(child)
                continue
            if isinstance(node, ast.ClassDef):
                self._field_factories(node, state)
                # methods used to be skipped entirely; walk them as functions of the class
                self._class_attributes(node, state)
                inner = state.child_scope(scope=state.scope, prefix=f"{node.name}.")
                self._walk_statements(node.body, inner, in_loop=False, module_level=False)
                state.merge_findings(inner)
                continue
            if isinstance(node, ast.Return):
                self._fixed_generator(node, state)
                if state.returns is not None:
                    state.returns.append(self._eval(node.value, state))
                    state.return_items.append(
                        tuple(self._eval(e, state) for e in node.value.elts)
                        if isinstance(node.value, ast.Tuple) else None)
                    state.return_maps.append(self._entries(node.value, state))
                if node.value is not None:
                    self._inspect_expr(node.value, state, in_loop=in_loop)
                continue
            if isinstance(node, ast.Global):
                state.local_names.difference_update(node.names)
                state.globals.update(node.names)
                continue
            if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
                state.loop_tails.add(id(node.body[-1]))
                before = set(state.chained)
                state.chained |= {t.id for a in _nodes(node, ast.Assign) for t in a.targets
                                  if isinstance(t, ast.Name)
                                  and self._eval(a.value, state).provenance not in STATIC_KINDS}
                self._walk_statements(node.body, state, in_loop=True, module_level=False)
                state.chained = before
                self._walk_statements(node.orelse, state, in_loop=in_loop, module_level=False)
                continue
            if isinstance(node, ast.If):
                self._walk_branches(node, state, in_loop=in_loop)
                continue
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    self._inspect_expr(item.context_expr, state, in_loop=in_loop)
                    for bound in _nodes(item.optional_vars, ast.Name) if item.optional_vars else ():
                        state.forget_items(bound.id)
                        state.values[bound.id] = UNKNOWN
                        state.assignment_loop[bound.id] = in_loop
                        if not module_level and bound.id not in state.globals:
                            state.local_names.add(bound.id)
                self._walk_statements(node.body, state, in_loop=in_loop, module_level=module_level)
                continue
            if isinstance(node, ast.Match):
                self._inspect_expr(node.subject, state, in_loop=in_loop)
                before = dict(state.values)
                after = dict(before)
                for case in node.cases:
                    state.values = dict(before)
                    self._walk_statements(case.body, state, in_loop=in_loop, module_level=False)
                    for name, value in state.values.items():
                        if value is not before.get(name) and not _predictable(
                                after.get(name, UNKNOWN) if after.get(name) is not before.get(name)
                                else UNKNOWN):
                            after[name] = value  # fixed in one case stays fixed
                state.values = after
                continue
            if isinstance(node, ast.Try):
                self._check_invalid_tag_handler(node, state, statements, in_loop=in_loop)
                before = dict(state.values)
                state.try_bodies.add(id(node.body))
                self._walk_statements(node.body, state, in_loop=in_loop, module_level=False)
                tried = {k: v for k, v in state.values.items()
                         if v is not before.get(k) and _predictable(v)}
                for handler in node.handlers:
                    self._walk_statements(handler.body, state, in_loop=in_loop, module_level=False)
                for name, value in tried.items():
                    if not _predictable(state.values.get(name, UNKNOWN)):
                        state.values[name] = value
                self._walk_statements(node.orelse, state, in_loop=in_loop, module_level=False)
                self._walk_statements(node.finalbody, state, in_loop=in_loop, module_level=False)
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                value_node = node.value
                if value_node is None:
                    continue
                value = self._eval(value_node, state)
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    self._session_key(target, value_node, state)
                    if not module_level:
                        self._note_fixed(target, value_node, state)
                    if isinstance(target, (ast.Tuple, ast.List)):
                        self._assign_unpacked(target, value_node, state, in_loop=in_loop)
                        continue
                    if (isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name)
                            and target.value.id not in state.boxes
                            and state.values.get(target.value.id, UNKNOWN).byte_length
                            and not _predictable(value)):
                        state.values[target.value.id] = UNKNOWN  # out[i] = key[i] >> 1
                    if (isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                            and target.value.id == "self"):
                        state.values[f"self.{target.attr}"] = value
                    item = state.item_key(target)
                    if item is not None:
                        state.values[item] = value
                        state.boxes.add(item.split("[", 1)[0])
                        if isinstance(value_node, ast.Call) and state.is_class(
                                state.qualname(value_node.func)):
                            state.instance_types[item] = state.qualname(value_node.func)
                        continue
                    if isinstance(target, ast.Name):
                        state.forget_items(target.id)
                        if isinstance(value_node, ast.Dict):
                            self._track_dict(target.id, value_node, state)
                        elif isinstance(value_node, ast.Call):
                            called = state.summary_for(value_node.func,
                                                       state.qualname(value_node.func), value_node)
                            for key, entry in called.returns_map if called else ():
                                state.values[f"{target.id}[{key!r}]"] = entry
                                state.boxes.add(target.id)
                        chosen = (state.qualname(value_node)
                                  if isinstance(value_node, (ast.Name, ast.Attribute)) else "")
                        if chosen and self._is_key_constructor(chosen):
                            state.chosen_classes[target.id] = chosen  # `cipher = aead.AESGCM`
                        else:
                            state.chosen_classes.pop(target.id, None)
                        state.values[target.id] = value
                        if self._fixed_size(value_node) is not None:
                            state.fixed_bytes.add(target.id)
                        state.assignment_loop[target.id] = in_loop
                        if module_level:
                            state.module_assigned.add(target.id)
                        elif target.id not in state.globals:
                            state.local_names.add(target.id)
                        if (
                            module_level
                            and self._looks_like_key(target.id)
                            and not (isinstance(node, ast.AnnAssign) and state.qualname(
                                node.annotation).endswith("TypeAlias"))
                            and self._long_lived(value, value_node)
                            and (value.byte_length is None or value.byte_length >= 8)
                            # `SECRET_KEY = "secret_key"` in a table of field names
                            and not (isinstance(value_node, ast.Constant) and str(
                                value_node.value).lower() == target.id.lower())
                        ):
                            state.report(
                                "KN006",
                                node,
                                {"reason_codes": ["MODULE_LEVEL_KEY"], "name": target.id},
                            )
                        if isinstance(value_node, ast.Call):
                            if ".".join(state.qualname(value_node.func).split(".")[-2:]) in \
                                    self.HAZMAT_MODES or state.qualname(
                                        value_node.func).endswith("Counter.new"):
                                state.mode_calls[target.id] = value_node
                            self._track_object(target.id, value_node, state)
                            constructed = state.qualname(value_node.func)
                            if state.is_class(constructed):
                                state.instance_types[target.id] = constructed
                            else:
                                state.instance_types.pop(target.id, None)
                self._inspect_expr(value_node, state, in_loop=in_loop)
                continue
            if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Attribute):
                grown = ast.unparse(node.target)
                held = state.values.get(grown, UNKNOWN)
                pads = (isinstance(node.value, ast.Call) and state.qualname(node.value.func)
                        == "bytes" and any(isinstance(x, ast.BinOp) for x in node.value.args[:1]))
                fixed = held.byte_length != 0 and (pads or self._eval(
                    node.value, state).provenance in {Provenance.LITERAL, Provenance.CONSTANT})
                if held.origin != "integer" and not fixed:
                    state.values.pop(grown, None)  # `self.key += digest`: no longer the literal
            if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                state.values[node.target.id] = AbstractValue(Provenance.COUNTER, None,
                                                             f"counter:{node.target.id}")
                state.assignment_loop[node.target.id] = True
                self._inspect_expr(node.value, state, in_loop=in_loop)
                continue
            if isinstance(node, ast.Expr):
                call = node.value
                if isinstance(call, ast.Call) and (
                        self._pycryptodome(state.qualname(call.func))
                        or (id(statements) in state.try_bodies
                            and self._aead_spec(state.qualname(call.func)) is not None)):
                    continue  # the cipher is dropped: a test of what the library supports
                if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                        and call.func.attr in {"encryptor", "decryptor"}
                        and isinstance(call.func.value, ast.Call) and not call.args):
                    continue  # `Cipher(...).encryptor()` dropped: nothing is encrypted
                if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                        and isinstance(call.func.value, ast.Name)
                        and call.func.attr in self.MUTATORS):
                    state.forget_items(call.func.value.id)
                self._inspect_expr(node.value, state, in_loop=in_loop)
                if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                        and isinstance(call.func.value, ast.Name) and call.func.value.id == "self"):
                    for name in [k for k in state.values if k.startswith("self.")]:
                        del state.values[name]  # self.load() may have replaced them
            else:
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.expr):
                        self._inspect_expr(child, state, in_loop=in_loop)

    # AEAD classes: (index of the nonce in .encrypt(...), allowed nonce lengths, key is raw bytes).
    # Lengths follow each library's documentation; AESSIV is deliberately absent (deterministic
    # by design, a repeated nonce is not a misuse there).
    AEAD_CLASSES: ClassVar[dict[str, tuple[int, frozenset[int], bool]]] = {
        "AESGCM": (0, frozenset({12}), True),
        "ChaCha20Poly1305": (0, frozenset({12}), True),
        "AESGCMSIV": (0, frozenset({12}), True),
        "AESCCM": (0, frozenset(range(7, 14)), True),
        "AESOCB3": (0, frozenset(range(12, 16)), True),
        "SecretBox": (1, frozenset({24}), True),     # PyNaCl, XSalsa20-Poly1305
        "Box": (1, frozenset({24}), False),          # PyNaCl, key is a PrivateKey object
        "Aead": (2, frozenset({24}), True),          # PyNaCl, XChaCha20-Poly1305
    }
    NACL_ONLY: ClassVar[set[str]] = {"SecretBox", "Box", "Aead"}
    KEY_ONLY: ClassVar[set[str]] = {"cryptography.fernet.Fernet"}  # nonce chosen internally
    # libsodium bindings as PyNaCl exposes them: name -> (nonce index, key index, nonce lengths)
    NACL_BINDINGS: ClassVar[dict[str, tuple[int, int | None, frozenset[int]]]] = {
        "crypto_secretbox": (1, 2, frozenset({24})),
        "crypto_secretbox_easy": (1, 2, frozenset({24})),
        "crypto_box": (1, None, frozenset({24})),
        "crypto_box_easy": (1, None, frozenset({24})),
        "crypto_box_afternm": (1, 2, frozenset({24})),
        "crypto_box_easy_afternm": (1, 2, frozenset({24})),
        "crypto_aead_chacha20poly1305_ietf_encrypt": (2, 3, frozenset({12})),
        "crypto_aead_chacha20poly1305_encrypt": (2, 3, frozenset({8})),
        "crypto_aead_xchacha20poly1305_ietf_encrypt": (2, 3, frozenset({24})),
    }
    # pycryptodome factories: .new(key, ..., nonce=...) -> allowed nonce lengths (None: mode-specific)
    PYCRYPTODOME_NEW: ClassVar[dict[str, frozenset[int] | None]] = {
        "AES.new": None,
        "ChaCha20_Poly1305.new": frozenset({8, 12, 24}),
        "ChaCha20.new": frozenset({8, 12, 24}),
        "Salsa20.new": frozenset({8}),
    }

    def _aead_spec(self, api: str) -> tuple[int, frozenset[int], bool] | None:
        short = api.rsplit(".", 1)[-1]
        spec = self.AEAD_CLASSES.get(short)
        if spec is None:
            return None
        if short in self.NACL_ONLY:
            return spec if api.startswith("nacl.") else None
        return spec if api == short or api.endswith(f".{short}") else None

    def _pycryptodome(self, api: str) -> str | None:
        return next((name for name in self.PYCRYPTODOME_NEW
                     if api == name or api.endswith(f".{name}")), None)

    def _key_arg(self, call: ast.Call) -> ast.expr | None:
        return self._positional(call, 0) or self._keyword(call, "key")

    def _encrypt_nonce(self, constructor_api: str, call: ast.Call) -> ast.expr | None:
        spec = self._aead_spec(constructor_api)
        if spec is None:
            return None
        return self._positional(call, spec[0]) or self._keyword(call, "nonce")

    def _nonce_lengths(self, api: str) -> frozenset[int] | None:
        base = api.removesuffix(".encrypt")
        spec = self._aead_spec(base)
        if spec is not None:
            return spec[1]
        if api.startswith("nacl.bindings.") and api.rsplit(".", 1)[-1] in self.NACL_BINDINGS:
            return self.NACL_BINDINGS[api.rsplit(".", 1)[-1]][2]
        factory = self._pycryptodome(api)
        return self.PYCRYPTODOME_NEW[factory] if factory else None

    MUTATORS: ClassVar[set[str]] = {"update", "setdefault", "pop", "popitem", "clear",
                                    "__setitem__", "append", "extend", "insert"}
    KEY_NAME = re.compile(r"^(?:[a-z0-9]+_)*(?:key|kek|dek|cek|secret)(?:_(?:bytes|material))?$")
    NONCE_NAME = re.compile(r"^(?:[a-z0-9]+_)*(?:iv|nonce)$")
    NONCE_SIZES: ClassVar[set[int]] = {8, 12, 13, 16, 24}
    KEY_SIZES: ClassVar[set[int]] = {16, 24, 32, 64}

    @staticmethod
    def _long_lived(value: AbstractValue, node: ast.expr) -> bool:
        """Key bytes kept in a module variable: fixed, or read from the environment or a file. A type
        alias, `None` or a handle returned by a key vault client holds no key bytes."""
        if (isinstance(node, ast.Constant) and isinstance(node.value, str)
                and re.match(r"^(?!.*(?:key|secret|pass|token))[a-z][a-z0-9]*(?:[-_.][a-z0-9]+)+$",
                             node.value)):
            return False  # KEY = "openai-api-base": the name of a setting
        if value.provenance in STATIC_KINDS:
            return value.provenance != Provenance.SECURE_RANDOM
        return any(n.attr in {"environ", "getenv", "read", "read_bytes"} for n in ast.walk(node)
                   if isinstance(n, ast.Attribute))

    @classmethod
    def _secret_kind(cls, name: str) -> str:
        """"key", "nonce" or "", from the words of a name: session_key, internalIV, on_wire_iv."""
        snake = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower().strip("_")
        if cls.NONCE_NAME.match(snake):
            return "nonce"
        return "key" if cls.KEY_NAME.match(snake) and "pub" not in snake else ""

    def _fixed_size(self, value: ast.expr, name: str = "") -> int | None:
        """Length of a byte string fixed in the source: `b"..."`, `bytes(16)`, `b"\\x00" * n`;
        0 when the length is only known at run time, None when the value is anything else.
        `key = b"\\x00" * len(key)` wipes the key and is not a value for it."""
        if isinstance(value, ast.Constant) and isinstance(value.value, bytes):
            return len(value.value) or None
        if (isinstance(value, ast.Call) and isinstance(value.func, ast.Name)
                and value.func.id == "bytes" and len(value.args) == 1 and not value.keywords):
            return self._constant_int(value.args[0]) or None
        if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Mult):
            for side, other in ((value.left, value.right), (value.right, value.left)):
                if isinstance(side, ast.Constant) and isinstance(side.value, bytes) and side.value:
                    count = self._constant_int(other)
                    if count is not None:
                        return len(side.value) * count or None
                    measured = [ast.unparse(c.args[0]) for c in _nodes(other, ast.Call)
                                if isinstance(c.func, ast.Name) and c.func.id == "len" and c.args]
                    return None if measured else 0
        return None

    def _fixed_secret(self, name: str, value: ast.expr) -> str:
        """Heuristic (reported with medium confidence): fixed bytes of a key or nonce size given to
        a key-like or nonce-like name, e.g. `key = b"0123...cdef"` or `session_iv = bytes(16)`."""
        kind = self._secret_kind(name)
        literal = isinstance(value, ast.Constant)
        if literal and isinstance(value.value, bytes) and self.IDENTIFIER.match(value.value):
            return ""  # a header or database key: b"content-encoding"
        if not literal and name.lower().endswith("secret"):
            return ""  # TLS 1.3 starts its key schedule from a secret of zero bytes
        size = self._fixed_size(self._decoded(value)) if kind else None
        allowed = self.KEY_SIZES if kind == "key" else self.NONCE_SIZES
        return kind if size is not None and (size == 0 or size in allowed) else ""

    @staticmethod
    def _decoded(value: ast.expr) -> ast.expr:
        """The bytes inside `base64.urlsafe_b64encode(b"..." * 2)`, the form of a Fernet key."""
        if isinstance(value, ast.Call) and len(value.args) == 1 and ast.unparse(
                value.func).endswith("b64encode"):
            return value.args[0]
        return value

    IDENTIFIER = re.compile(rb"^(?!.*(?:key|secret|pass|crypt))[a-z0-9]+(?:[-_:/.][a-z0-9]+)+$")
    UNSET = re.compile(r"(?:^|_)(?:init|reset|clear|close|wipe|zeroize|destroy|erase|del|stop|"
                       r"exit|dispose|mock|fake|dummy|test|self_?test)(?:_|$)", re.IGNORECASE)

    def _note_fixed(self, target: ast.expr, value: ast.expr, state: _AnalysisState) -> None:
        """Remember `key = FIXED` / `self._key = FIXED` until the end of the function; giving the
        name another value, or a data-flow finding for it, drops the note."""
        if state.silent or state.debugging or not isinstance(target, (ast.Name, ast.Attribute)):
            return
        where = target.id if isinstance(target, ast.Name) else ast.unparse(target)
        name = where.rsplit(".", 1)[-1]
        # an attribute given a fixed value while an object is set up or torn down is a placeholder
        unset = isinstance(target, ast.Attribute) and self.UNSET.search(
            state.scope.rsplit(".", 1)[-1]) and state.guarded != where and (
                self._decoded(value) is value)
        if self._fixed_secret(name, value) and not unset and not state.in_test():
            state.literal_keys[where] = ast.Assign(
                targets=[target], value=value, lineno=target.lineno, col_offset=target.col_offset)
        else:
            state.literal_keys.pop(where, None)

    WIPES = re.compile(r"(?:^|_)(?:close|wipe|zeroize|zero|destroy|erase|clear|del|exit|dispose|"
                       r"cleanup|burn)(?:_|$)", re.IGNORECASE)
    GENERATOR = re.compile(r"(?:^|_)(?:generate|gen|random|rand|create|make|new|fresh)(?:_|$)|_generator$")
    RANDOM_HELPER = re.compile(r"(?:^|_)(?:random|rand|urandom)_(?:bytes|string|str|data|octets)$")

    def _fixed_generator(self, node: ast.Return, state: _AnalysisState) -> None:
        """`def generate_nonce(self): return b"\\x00" * 12`: a function whose name promises a fresh
        key, nonce or random bytes hands out a fixed value on this path."""
        name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", state.scope.rsplit(".", 1)[-1]).lower()
        if state.silent or state.debugging or node.value is None or state.in_test() or re.search(
                r"mock|fake|dummy|test|example", state.scope, re.IGNORECASE):
            return
        helper = bool(self.RANDOM_HELPER.search(name))
        if not helper and not self.GENERATOR.search(name):
            return
        name = name.removesuffix("_generator")
        parts = (node.value.elts if isinstance(node.value, ast.Tuple) else [node.value])
        for part in parts:
            own = part.id if isinstance(part, ast.Name) and len(parts) > 1 else name
            kind = "random" if helper else self._secret_kind(own)
            value = self._eval(part, state)
            sizes = self.KEY_SIZES if kind == "key" else self.NONCE_SIZES | self.KEY_SIZES
            if (not kind or value.provenance not in {Provenance.LITERAL, Provenance.CONSTANT}
                    or value.origin == "integer" or not self._made_of_bytes(part, state)
                    or (isinstance(part, ast.Constant) and isinstance(part.value, bytes)
                        and self.IDENTIFIER.match(part.value))
                    or (value.byte_length is not None and value.byte_length not in sizes)):
                continue
            rule = {"key": "KN001", "nonce": "KN003"}.get(kind, "KN002")
            state.literal_keys.pop(getattr(part, "id", ""), None)
            state.report(rule, node, {"api": f"{state.scope}()", "source_kind": "constant",
                                      "reason_codes": ["GENERATOR_RETURNS_FIXED_VALUE"]},
                         Confidence.MEDIUM)

    def _made_of_bytes(self, node: ast.expr, state: _AnalysisState) -> bool:
        """The fixed value is a byte string, not a label such as `"user:"` for a cache key."""
        while isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            node = node.func.value  # FIXED.hex(), FIXED.encode("hex")
        if self._fixed_size(node) is not None:
            return True
        return isinstance(node, ast.Name) and node.id in state.fixed_bytes

    def _assign_unpacked(self, target: ast.Tuple | ast.List, value_node: ast.expr,
                         state: _AnalysisState, *, in_loop: bool) -> None:
        """`a, b = f()` / `a, b = x, y`: element-wise when known, otherwise every name is reset
        (a stale constant must not survive the reassignment)."""
        values: tuple[AbstractValue, ...] | None = None
        if isinstance(value_node, (ast.Tuple, ast.List)) and len(value_node.elts) == len(
                target.elts):
            values = tuple(self._eval(e, state) for e in value_node.elts)
        elif isinstance(value_node, ast.Call):
            summary = state.summary_for(value_node.func, state.qualname(value_node.func),
                                        value_node)
            if summary is not None and summary.returns_items is not None and len(
                    summary.returns_items) == len(target.elts):
                values = tuple(AbstractValue(v.provenance, v.byte_length, f"{summary.name}()")
                               if v.provenance in STATIC_KINDS else v
                               for v in summary.returns_items)
        for index, element in enumerate(target.elts):
            if isinstance(element, ast.Name):
                state.forget_items(element.id)
                state.literal_keys.pop(element.id, None)
                state.values[element.id] = values[index] if values else UNKNOWN
                state.assignment_loop[element.id] = in_loop
                if element.id not in state.globals:
                    state.local_names.add(element.id)

    def _session_key(self, target: ast.expr, value: ast.expr, state: _AnalysisState) -> None:
        """Flask signs sessions with `app.secret_key` / `app.config["SECRET_KEY"]`."""
        # `self.secret_key` in a class of one's own is not Flask's setting
        named = (isinstance(target, ast.Attribute) and target.attr == "secret_key"
                 and ast.unparse(target.value) != "self") or (
            isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant)
            and target.slice.value == "SECRET_KEY" and isinstance(target.value, ast.Attribute)
            and target.value.attr == "config")
        if (named and not state.is_test_file() and self._eval(value, state).byte_length != 0
                and any(v == "flask" or v.startswith("flask.") for v in state.aliases.values())):
            self._check_key(value, target, "flask.Flask.secret_key", state)

    def _entries(self, node: ast.expr | None, state: _AnalysisState
                 ) -> dict[object, AbstractValue] | None:
        if isinstance(node, ast.Dict):
            return {k.value: self._eval(v, state)
                    for k, v in zip(node.keys, node.values, strict=True)
                    if isinstance(k, ast.Constant) and isinstance(k.value, (str, int))}
        if isinstance(node, ast.Name) and node.id in state.boxes:
            start = f"{node.id}["
            return {ast.literal_eval(k[len(start):-1]): v for k, v in state.values.items()
                    if k.startswith(start)}
        return None

    def _track_dict(self, name: str, node: ast.Dict, state: _AnalysisState) -> None:
        for key, value in zip(node.keys, node.values, strict=True):
            if isinstance(key, ast.Constant) and isinstance(key.value, (str, int)):
                item = f"{name}[{key.value!r}]"
                state.values[item] = self._eval(value, state)
                state.boxes.add(name)
                if isinstance(value, ast.Call) and state.is_class(state.qualname(value.func)):
                    state.instance_types[item] = state.qualname(value.func)

    def _track_object(self, name: str, call: ast.Call, state: _AnalysisState) -> None:
        api = state.qualname(call.func)
        key = self._key_arg(call)
        if key is None:
            return
        if self._is_key_constructor(api):
            state.objects[name] = ObjectState(
                api=api, key=self._eval(key, state), line=call.lineno,
                key_ref=state.identity(key),
            )
        elif self._pycryptodome(api):
            nonce_node = self._keyword(call, "nonce")
            mode = self._positional(call, 1) or self._keyword(call, "mode")
            tagged = not api.endswith("AES.new") or state.qualname(mode).endswith(
                ("_GCM", "_CCM", "_EAX", "_OCB", "_SIV")) if mode is not None else True
            state.objects[name] = ObjectState(
                verified=not tagged,  # CBC, CTR, CFB and ECB have no tag to skip
                api=api,
                key=self._eval(key, state),
                nonce=self._eval(nonce_node, state) if nonce_node else UNKNOWN,
                line=call.lineno,
                key_ref=state.identity(key),
            )

    HAZMAT_MODES: ClassVar[tuple[str, ...]] = ("modes.GCM", "modes.CBC", "modes.CTR",
                                               "modes.OFB", "modes.CFB", "modes.CFB8")
    HAZMAT_KEYED: ClassVar[tuple[str, ...]] = ("algorithms.AES", "algorithms.AES128",
                                               "algorithms.AES256", "algorithms.ChaCha20",
                                               "algorithms.Camellia", "algorithms.SM4")

    def _hazmat(self, node: ast.Call, api: str, state: _AnalysisState, *, in_loop: bool) -> None:
        """cryptography's low-level API: Cipher(algorithms.AES(key), modes.GCM(iv))."""
        if "cryptography.hazmat" not in api and not api.startswith(("modes.", "algorithms.")):
            return
        short = ".".join(api.split(".")[-2:])
        if api.endswith(".Cipher"):
            # the IV matters where the mode is used to encrypt, not where a mode object is built
            # (backends build CBC(b"\x00" * n) only to ask whether CBC is supported)
            mode = self._positional(node, 1) or self._keyword(node, "mode")
            chosen = self._positional(node, 0) or self._keyword(node, "algorithm")
            for part, check in ((chosen, "key"), (mode, "nonce")):
                part = part.body if isinstance(part, ast.IfExp) else part
                # Cipher(self.algorithm(key), spec.mode(iv)): whichever is picked at run time, the
                # first argument is the key or the IV
                if (isinstance(part, ast.Call) and part.args and not isinstance(
                        part.args[0], ast.Starred) and not state.qualname(part.func).startswith(
                            ("cryptography.", "algorithms.", "modes."))):
                    if check == "key":
                        self._check_key(part.args[0], part, "Cipher(algorithm)", state)
                    else:
                        self._check_nonce(part.args[0], part, "Cipher(mode)", state,
                                          in_loop=in_loop)
            if isinstance(mode, ast.Name):
                mode = state.mode_calls.get(mode.id)
            if isinstance(mode, ast.Call):
                mode_short = ".".join(state.qualname(mode.func).split(".")[-2:])
                iv = self._positional(mode, 0) or self._keyword(mode, "initialization_vector") \
                    or self._keyword(mode, "nonce")
                if mode_short in self.HAZMAT_MODES and iv is not None:
                    self._check_nonce(iv, mode, mode_short, state, in_loop=in_loop)
        elif short in self.HAZMAT_KEYED:
            key = self._positional(node, 0) or self._keyword(node, "key")
            if key is not None:
                self._check_key(key, node, short, state)
            nonce = self._positional(node, 1) or self._keyword(node, "nonce")
            if short == "algorithms.ChaCha20" and nonce is not None:
                self._check_nonce(nonce, node, short, state, in_loop=in_loop)

    def _mode_cipher(self, node: ast.Call, state: _AnalysisState, *, in_loop: bool) -> None:
        """`cipher = CIPHERS[name]; cipher.new(key, cipher.MODE_CBC, iv)`: the class is picked at
        run time, but the mode constant shows that this builds a cipher."""
        mode = self._positional(node, 1) or self._keyword(node, "mode")
        if not (isinstance(node.func, ast.Attribute) and node.func.attr == "new"
                and isinstance(mode, ast.Attribute) and mode.attr.startswith("MODE_")):
            return
        key = self._key_arg(node)
        if key is not None:
            self._check_key(key, node, "cipher.new", state)
        iv = self._positional(node, 2) or next(
            (k.value for k in node.keywords if k.arg in {"iv", "IV", "nonce"}), None)
        if iv is not None and mode.attr != "MODE_ECB":
            self._check_nonce(iv, node, "cipher.new", state, in_loop=in_loop)

    def _xor_keys(self, expr: ast.expr, state: _AnalysisState) -> None:
        """A home-made stream cipher: `bytes(a ^ b for a, b in zip(data, key))`, or
        `data[i] ^ key[i % len(key)]`."""
        for node in _nodes(expr, ast.BinOp, ast.GeneratorExp, ast.ListComp):
            found: list[ast.expr] = []
            if isinstance(node, ast.BinOp):
                found = [x.value for x in (node.left, node.right)
                         if isinstance(node.op, ast.BitXor) and isinstance(x, ast.Subscript)
                         and isinstance(x.slice, ast.BinOp) and isinstance(x.slice.op, ast.Mod)]
            elif (isinstance(node.elt, ast.BinOp) and isinstance(node.elt.op, ast.BitXor)
                    and isinstance(node.generators[0].iter, ast.Call)
                    and state.qualname(node.generators[0].iter.func) == "zip"):
                found = [a.args[0] if isinstance(a, ast.Call) and a.args and state.qualname(
                    a.func).endswith("cycle") else a for a in node.generators[0].iter.args]
            for part in found:
                name = part.attr if isinstance(part, ast.Attribute) else getattr(part, "id", "")
                if self._secret_kind(name) == "key":
                    self._check_key(part, node, "xor", state)

    def _inspect_expr(self, expr: ast.expr, state: _AnalysisState, *, in_loop: bool) -> None:
        self._xor_keys(expr, state)
        for node in _nodes(expr, ast.Call):
            api = state.qualname(node.func)
            self._hazmat(node, api, state, in_loop=in_loop)
            binding = (self.NACL_BINDINGS.get(api.rsplit(".", 1)[-1])
                       if api.startswith("nacl.bindings.") else None)
            if binding is not None:
                nonce_at, key_at, _ = binding
                nonce_arg = self._positional(node, nonce_at) or self._keyword(node, "nonce")
                if nonce_arg is not None:
                    self._check_nonce(nonce_arg, node, api, state, in_loop=in_loop)
                key_arg = (self._positional(node, key_at) or self._keyword(node, "key")
                           if key_at is not None else None)
                if key_arg is not None:
                    self._check_key(key_arg, node, api, state)
            self._fixed_argument(node, api, state)
            token = api.startswith(("jwt.", "jose.", "authlib.", "itsdangerous.", "pyotp."))
            for mac_key in ([] if token and state.is_test_file() else self._mac_keys(node, api)):
                extract = not token and not re.search(r"\.keywrap\.|\.twofactor\.", api)
                if not self._labels(mac_key, node, extract=extract):
                    self._check_key(mac_key, node, api, state, sink="mac")
            key_node = self._key_arg(node)
            if api in self.KEY_ONLY and key_node is not None:
                self._check_key(key_node, node, api, state)
            if self._is_key_constructor(api) and key_node is not None:
                spec = self._aead_spec(api)
                if spec is None or spec[2]:
                    self._check_key(key_node, node, api, state)
            elif self._pycryptodome(api) and key_node is not None:
                self._check_key(key_node, node, api, state)
                nonce_node = self._keyword(node, "nonce")
                if isinstance(nonce_node, ast.Constant) and nonce_node.value == b"":
                    nonce_node = self._keyword(node, "initial_value")  # CTR with the whole block
                nonce_node = nonce_node or (
                    self._positional(node, 2) if api.endswith("AES.new") else None)
                counter = self._keyword(node, "counter")
                if isinstance(counter, ast.Name):
                    counter = state.mode_calls.get(counter.id)
                if isinstance(counter, ast.Call) and state.qualname(counter.func).endswith(
                        "Counter.new"):
                    start = self._keyword(counter, "initial_value")
                    if start is not None and self._eval(start, state).origin != "integer":
                        nonce_node = start
                if nonce_node:
                    self._check_nonce(nonce_node, node, api, state, in_loop=in_loop)
            else:
                self._mode_cipher(node, state, in_loop=in_loop)

            if (isinstance(node.func, ast.Attribute) and node.func.attr == "encrypt"
                    and isinstance(node.func.value, ast.Attribute)):
                held = state.attribute_object(node.func.value)
                nonce_node = self._encrypt_nonce(held, node) if held else None
                if held and nonce_node is not None:
                    self._check_nonce(nonce_node, node, f"{held}.encrypt", state,
                                      in_loop=in_loop)
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                obj = state.objects.get(node.func.value.id)
                if obj:
                    method = node.func.attr
                    if method == "encrypt":
                        nonce_node = self._encrypt_nonce(obj.api, node)
                        if nonce_node is not None:
                            self._check_nonce(nonce_node, node, f"{obj.api}.encrypt", state,
                                              in_loop=in_loop)
                        state.record_key_purpose(obj.key_ref, "encryption", node)
                    elif method == "decrypt":
                        obj.decrypted_line = node.lineno
                    elif method in {"verify", "decrypt_and_verify"}:
                        obj.verified = True
                    elif method == "sign":
                        state.record_key_purpose(obj.key_ref, "signing", node)

            summary = state.summary_for(node.func, api, node)
            if summary is not None:
                for param in summary.nonce_params:
                    arg = self._argument(node, summary.params, param)
                    if arg is not None:
                        self._check_nonce(arg, node, f"{summary.name}()", state, in_loop=in_loop,
                                          via=summary.name, dispatch=summary.dispatch)
                for param in summary.key_params:
                    arg = self._argument(node, summary.params, param)
                    if arg is not None:
                        self._check_key(arg, node, f"{summary.name}()", state, via=summary.name,
                                        dispatch=summary.dispatch)
                for param in summary.mac_params:
                    arg = self._argument(node, summary.params, param)
                    if arg is not None and not self._labels(arg, node, extract=False):
                        self._check_key(arg, node, f"{summary.name}()", state, via=summary.name,
                                        dispatch=summary.dispatch, sink="mac")

            # High-level AEAD APIs are commonly used as a one-shot chain, for example
            # AESGCM(key).encrypt(nonce, data, aad), without assigning the object first.
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Call):
                constructor = node.func.value
                constructor_api = state.qualname(constructor.func)
                nonce_node = (self._encrypt_nonce(constructor_api, node)
                              if node.func.attr == "encrypt"
                              and self._key_arg(constructor) is not None else None)
                if self._is_key_constructor(constructor_api) and nonce_node is not None:
                    self._check_nonce(nonce_node, node, f"{constructor_api}.encrypt", state,
                                      in_loop=in_loop)

            if api.endswith((".sign", ".DSS.new")):
                k_node = self._keyword(node, "k") or self._keyword(node, "randfunc")
                if k_node:
                    value = self._eval(k_node, state)
                    if value.provenance in {
                        Provenance.LITERAL,
                        Provenance.CONSTANT,
                        Provenance.WEAK_RANDOM,
                        Provenance.TIME_DERIVED,
                    }:
                        state.report(
                            "KN007",
                            node,
                            {
                                "api": api,
                                "source_kind": value.provenance.value,
                                "reason_codes": ["SIGNATURE_NONCE_UNSAFE"],
                            },
                        )

    def _fixed_argument(self, node: ast.Call, api: str, state: _AnalysisState) -> None:
        """`Session(key_material=bytes(32))`: fixed bytes passed under a key-like or nonce-like
        name to a call whose inside is not known to use it as such."""
        if state.silent or state.in_test() or self._is_key_constructor(api):
            return
        # `key=b"..."` names an entry of a table as often as a secret: ask for more than the word
        named = [(k.arg, k.value) for k in node.keywords if k.arg
                 and not (k.arg == "key" and isinstance(k.value, ast.Constant))]
        summary = state.summary_for(node.func, api, node)
        params: tuple[str, ...] = ()
        if summary is not None:
            params = summary.params if summary.name.endswith("__init__") else ()
        elif isinstance(node.func, ast.Name) and node.func.id == "cls" and state.scope_prefix:
            summary = state.resolve_method(state.scope_prefix[:-1], "__init__")
            params = summary.params if summary is not None else ()
        named += [(n, a) for n, a in zip(params, node.args, strict=False)
                  if not isinstance(a, ast.Starred)]
        known = summary.key_params | summary.nonce_params | summary.mac_params if summary else ()
        for name, value in named:
            if name not in known and self._fixed_secret(name, value) and not re.search(
                    r"decrypt|decode|unseal|open|verify|dummy|mock", f"{api} {state.scope}",
                    re.IGNORECASE):
                state.report_fixed(name, value, value)

    # function -> position of the key; `key=` is accepted everywhere
    MAC_KEYS: ClassVar[dict[str, int]] = {
        "hmac.new": 0, "hmac.HMAC": 0, "hmac.digest": 0,
        "cryptography.hazmat.primitives.hmac.HMAC": 0,
        "cryptography.hazmat.primitives.poly1305.Poly1305": 0,
        "Crypto.Hash.HMAC.new": 0, "Cryptodome.Hash.HMAC.new": 0,
        "Crypto.Hash.CMAC.new": 0, "Cryptodome.Hash.CMAC.new": 0,
        "Crypto.Hash.Poly1305.new": 9, "Cryptodome.Hash.Poly1305.new": 9,
        "hashlib.blake2b": 9, "hashlib.blake2s": 9,
        "cryptography.hazmat.primitives.twofactor.totp.TOTP": 0,
        "cryptography.hazmat.primitives.twofactor.hotp.HOTP": 0,
        "jwt.encode": 1, "jose.jwt.encode": 1, "authlib.jose.jwt.encode": 2,
        **{f"itsdangerous.{c}": 0 for c in (
            "Signer", "TimestampSigner", "Serializer", "TimedSerializer", "URLSafeSerializer",
            "URLSafeTimedSerializer")},
        "pyotp.TOTP": 0, "pyotp.HOTP": 0, "pyotp.totp.TOTP": 0, "pyotp.hotp.HOTP": 0,
        "cryptography.hazmat.primitives.keywrap.aes_key_wrap": 0,
        "cryptography.hazmat.primitives.keywrap.aes_key_wrap_with_padding": 0}
    SECRET_INPUT = re.compile(r"seed|ikm|entropy|prk|pre_?master|shared_?(?:secret|key)",
                              re.IGNORECASE)
    # public text used in place of an HMAC key: "Bitcoin seed" (BIP 32), "ed25519 seed" (SLIP-10),
    # "WebAppData" (Telegram), "Tor safe cookie authentication server-to-controller hash"
    KDF_LABEL = re.compile(r"seed$|^WebAppData$|^(?!.*(?:key|secret|pass))(?:[a-z-]+ ){3,}[a-z-]+$",
                           re.IGNORECASE)

    @classmethod
    def _label_text(cls, value: object) -> bool:
        text = value.decode("latin-1") if isinstance(value, bytes) else value
        # One byte is no key: ratchets separate their chains with b"\x01" and b"\x02".
        return isinstance(text, str) and (len(text) == 1 or bool(cls.KDF_LABEL.search(text)))

    def _mac_keys(self, node: ast.Call, api: str) -> list[ast.expr]:
        at = self.MAC_KEYS.get(api)
        if at is None:
            return []
        if ".keywrap." in api:  # a wrapped key is a key as well
            found = [self._positional(node, 0) or self._keyword(node, "wrapping_key"),
                     self._positional(node, 1) or self._keyword(node, "key_to_wrap")]
        else:
            found = [self._positional(node, at) or self._keyword(
                node, {"pyotp": "s", "itsdangerous": "secret_key"}.get(
                    api.split(".")[0], "key"))]
        return [f for f in found if f is not None]

    @classmethod
    def _labels(cls, key: ast.expr, call: ast.Call, *, extract: bool = True) -> bool:
        """HMAC used to extract or derive a key: the "key" is a public salt or label (HKDF-Extract
        in RFC 5869, "Bitcoin seed" in BIP 32) and the secret is the message."""
        def named(node: ast.expr) -> str:
            return " ".join([n.id for n in _nodes(node, ast.Name)]
                            + [n.attr for n in _nodes(node, ast.Attribute)])
        text = key.func.value if (isinstance(key, ast.Call)
                                  and isinstance(key.func, ast.Attribute)) else key
        if isinstance(text, ast.Constant) and cls._label_text(text.value):
            return True
        choices = key.values if isinstance(key, ast.BoolOp) else [key]
        if "salt" in named(key).lower() or extract and any(
                isinstance(c, ast.BinOp) and isinstance(c.op, ast.Mult)
                or isinstance(c, ast.Call) and ast.unparse(c.func) == "bytes" for c in choices):
            return True  # HKDF-Extract: zero bytes written in the call are its default salt
        for arg in [*call.args, *(k.value for k in call.keywords)]:
            while isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute):
                arg = arg.func.value  # token.encode()
            if arg is not key and isinstance(arg, ast.BinOp) and re.search(
                    r"priv|seed", named(arg), re.IGNORECASE):
                return True  # RFC 6979 and BIP 32 mix the private key into the message
            if (arg is not key and isinstance(arg, (ast.Name, ast.Attribute, ast.Subscript))
                    and cls.SECRET_INPUT.search(named(arg))):
                return True
        return False

    @staticmethod
    def _record_sink(value: AbstractValue, kind: str, state: _AnalysisState) -> None:
        if state.sinks is None or not value.origin:
            return
        if value.origin.startswith("param:"):
            state.sinks[kind].add(value.origin.removeprefix("param:"))
        elif value.origin.startswith("selfattr:"):
            state.sinks[kind].add("self." + value.origin.removeprefix("selfattr:"))

    def _check_key(
        self, value_node: ast.expr, node: ast.AST, api: str, state: _AnalysisState,
        *, via: str | None = None, dispatch: str = "", sink: str = "key",
    ) -> None:
        value = self._eval(value_node, state)
        if sink == "mac" and value.origin == "label":
            return
        self._record_sink(value, sink, state)
        context = _context(value, via, dispatch)
        if value.byte_length == 0:
            return  # `self.key = b""`: not set yet
        if isinstance(value_node, ast.Name) and value_node.id in state.chained \
                and not state.assignment_loop.get(value_node.id, False):
            return  # `h = zeros; for block in data: h = compress(key=h, block)`: a hash's start
        if value.provenance in {Provenance.LITERAL, Provenance.CONSTANT}:
            state.literal_keys.pop(value.origin or "", None)
            if isinstance(value_node, (ast.Name, ast.Attribute)):
                state.literal_keys.pop(ast.unparse(value_node), None)
            reason = ("KEY_STATIC_DEFAULT_ARGUMENT" if (value.origin or "").startswith("default:")
                      else "KEY_STATIC_VALUE")
            state.report(
                "KN001",
                node,
                {
                    "api": api,
                    "source_kind": value.provenance.value,
                    "reason_codes": [reason],
                    **context,
                },
            )
        elif value.provenance in {Provenance.WEAK_RANDOM, Provenance.TIME_DERIVED}:
            state.report(
                "KN002",
                node,
                {
                    "api": api,
                    "source_kind": value.provenance.value,
                    "reason_codes": ["KEY_WEAK_SOURCE"],
                    **context,
                },
            )

    def _check_nonce(
        self,
        value_node: ast.expr,
        node: ast.AST,
        api: str,
        state: _AnalysisState,
        *,
        in_loop: bool,
        via: str | None = None,
        dispatch: str = "",
    ) -> None:
        value = self._eval(value_node, state)
        self._record_sink(value, "nonce", state)
        context = _context(value, via, dispatch)
        reason: list[str] = []
        if value.byte_length != 0 and value.provenance in {
                Provenance.LITERAL, Provenance.CONSTANT}:  # b"": the cipher takes no IV
            reason.append("NONCE_CONSTANT_DEFAULT_ARGUMENT"
                          if (value.origin or "").startswith("default:") else "NONCE_CONSTANT")
        if (value.origin or "").startswith("once:"):
            reason.append("NONCE_DEFAULT_EVALUATED_ONCE")
        if (
            isinstance(value_node, ast.Name)
            and in_loop
            and not re.search(r"decrypt|decode|open|unseal", state.scope.rsplit(".", 1)[-1])
            and not re.search(r"decrypt|unseal", via or "")
            and not state.assignment_loop.get(value_node.id, False)
        ):
            reason.append("NONCE_LOOP_INVARIANT")
        if reason:
            if isinstance(value_node, (ast.Name, ast.Attribute)):
                state.literal_keys.pop(ast.unparse(value_node), None)
            state.report(
                "KN003",
                node,
                {"api": api, "source_kind": value.provenance.value, "reason_codes": reason,
                 **context},
            )
        elif value.provenance in {Provenance.WEAK_RANDOM, Provenance.TIME_DERIVED}:
            state.report(
                "KN002",
                node,
                {
                    "api": api,
                    "source_kind": value.provenance.value,
                    "reason_codes": ["NONCE_WEAK_SOURCE"],
                    **context,
                },
            )
        allowed = self._nonce_lengths(api)
        if allowed and value.byte_length is not None and value.byte_length not in allowed:
            state.report(
                "KN008",
                node,
                {
                    "api": api,
                    "observed_length": value.byte_length,
                    "required_length": (next(iter(allowed)) if len(allowed) == 1
                                        else f"{min(allowed)}-{max(allowed)}"
                                        if max(allowed) - min(allowed) + 1 == len(allowed)
                                        else sorted(allowed)),
                    "reason_codes": ["NONCE_LENGTH"],
                },
            )

    AUTH_CALLS: ClassVar[set[str]] = {"decrypt", "decrypt_and_verify", "verify", "finalize",
                                      "open"}

    @classmethod
    def _calls_auth(cls, nodes: Iterable[ast.AST]) -> bool:
        for root in nodes:
            for item in ast.walk(root):
                if isinstance(item, ast.Call):
                    func = item.func
                    name = func.attr if isinstance(func, ast.Attribute) else (
                        func.id if isinstance(func, ast.Name) else "")
                    if name == "open" and (isinstance(func, ast.Name) or len(item.args) + len(
                            item.keywords) < 2 or any(isinstance(a, ast.Constant)
                                                      and isinstance(a.value, str)
                                                      for a in item.args)):
                        continue  # open(path), gzip.open(path, "rb")
                    if name in cls.AUTH_CALLS:
                        return True
        return False

    EXITS: ClassVar[set[str]] = {"exit", "quit", "sys.exit", "os._exit"}

    def _effect_inside(self, node: ast.Try) -> bool:
        """Everything done with the plaintext stands in the `try` after the check, and nothing runs
        after the handler. A function that ends with a bare `verify()` is different: its caller
        cannot tell success from failure."""
        return not node.orelse and not node.finalbody and (
            isinstance(node.body[-1], ast.Return) or not self._calls_auth(node.body[-1:]))

    @classmethod
    def _tails(cls, body: list[ast.stmt]) -> Iterator[int]:
        """Statements after which the function has nothing left to run, by id()."""
        last = body[-1] if body else None
        if last is None:
            return
        yield id(last)
        if isinstance(last, ast.If):
            yield from cls._tails(last.body)
            yield from cls._tails(last.orelse)
        elif isinstance(last, (ast.With, ast.AsyncWith)):
            yield from cls._tails(last.body)

    def _check_invalid_tag_handler(self, node: ast.Try, state: _AnalysisState,
                                   block: list[ast.stmt], *, in_loop: bool) -> None:
        """A failed tag/MAC check must stop processing. InvalidTag/InvalidSignature are crypto by
        definition; ValueError counts only when the try block decrypts or verifies (pycryptodome
        raises ValueError on MAC failure). Re-trying the decryption in the handler (key rotation)
        is fail-closed, since the retry raises on failure, and so is `ok = False` (a verifier that
        reports failure to its caller). When the try block ends with `return decrypt(...)` or sets a
        success flag, code after the handler runs without the data, unless it returns a fixed value."""
        after = block[block.index(node) + 1:] if node in block else []
        accepts = any(isinstance(x, ast.Return) and isinstance(x.value, ast.Constant)
                      and x.value.value not in (None, False) for s in after
                      for x in ast.walk(s))
        ends = after[-1] if after else None
        refuses = isinstance(ends, ast.Raise) or (
            isinstance(ends, ast.Return) and isinstance(ends.value, ast.Constant)
            and ends.value.value in (None, False))  # success returned earlier, inside try/else
        last = node.body[-1]
        if isinstance(last, (ast.Break, ast.Continue)) and len(node.body) > 1:
            last = node.body[-2]
        skips = not accepts and (
            (isinstance(last, ast.Return) and self._calls_auth([last]))
            or (refuses and isinstance(last, ast.Return))
            or (refuses and any(isinstance(x, ast.Return) for s in node.orelse
                                for x in ast.walk(s)))
            or (len(node.body) > 1 and isinstance(last, ast.Assign)
                and isinstance(last.value, ast.Constant) and last.value.value is True))
        for handler in node.handlers:
            if handler.type is None:
                continue
            name = state.qualname(handler.type)
            crypto_exc = name.endswith(("InvalidTag", "InvalidSignature"))
            if not crypto_exc and not (name.endswith("ValueError") and any(
                    v.startswith(("Crypto.", "Cryptodome.")) for v in state.aliases.values())
                                       and self._calls_auth(node.body)):
                continue
            tried = {state.qualname(c.func) for s in node.body for c in _nodes(s, ast.Call)}
            if any(isinstance(s, (ast.Assign, ast.Return)) and isinstance(s.value, ast.Call)
                   and state.qualname(s.value.func) in tried for s in handler.body):
                continue  # the same call again, e.g. with the previous key: it still verifies
            if "UnicodeDecodeError" in name and not any("verify" in t for t in tried):
                continue  # text decoding after a cipher without a tag
            handled = [s.value for s in handler.body if isinstance(s, ast.Expr)
                       and isinstance(s.value, ast.Call)]
            if any(found is not None and found.raises for found in (
                    state.summary_for(c.func, state.qualname(c.func), c) for c in handled)):
                continue  # self._handle_error(...) raises for this handler
            if any(isinstance(s, ast.Assign) and isinstance(s.value, ast.Constant)
                   and s.value.value is True and any(
                       isinstance(t, ast.Name) and FAILURE.search(t.id) for t in s.targets)
                   for s in handler.body):
                continue  # `failed = True`
            done = handler.body[-1]
            if isinstance(done, ast.Continue) or (isinstance(done, ast.Pass) and (
                    id(node) in state.loop_tails
                    # success returned inside the try; the rest only moves on to the next item
                    or (in_loop and isinstance(last, ast.Return) and not accepts
                        and not any(isinstance(x, ast.Return) for s in after
                                    for x in ast.walk(s))))):
                continue  # this item is dropped, the next key or record is tried
            given = [s.value.value for s in handler.body
                     if isinstance(s, ast.Assign) and isinstance(s.value, ast.Constant)]
            signals_failure = len(given) == len(handler.body) and not any(given) and any(
                g is False or g is None for g in given)
            leaves = any(state.qualname(c.func) in self.EXITS for c in _nodes(handler, ast.Call))
            fail_closed = (leaves or (id(node) in state.function_tails and self._effect_inside(node)
                                      ) or any(isinstance(x, (ast.Raise, ast.Return)) for x in ast.walk(handler))
                           or self._calls_auth(handler.body) or signals_failure or skips)
            if not fail_closed:
                state.report(
                    "KN005",
                    handler,
                    {"exception": name, "reason_codes": ["AUTH_FAILURE_CONTINUES"]},
                )

    def _eval(self, node: ast.expr | None, state: _AnalysisState) -> AbstractValue:
        if node is None:
            return UNKNOWN
        if isinstance(node, ast.Constant):
            if node.value is None:
                return AbstractValue(Provenance.UNKNOWN, origin="none")  # "not set", never a key
            if isinstance(node.value, int):
                return AbstractValue(Provenance.LITERAL, None, "integer")
            length = len(node.value) if isinstance(node.value, (bytes, str)) else None
            return AbstractValue(Provenance.LITERAL, length,
                                 "label" if self._label_text(node.value) else "literal")
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            return _either([self._eval(v, state) for v in node.values])
        if isinstance(node, ast.IfExp):
            return _either([self._eval(node.body, state), self._eval(node.orelse, state)])
        if isinstance(node, ast.Name):
            value = state.values.get(node.id, UNKNOWN)
            if value.provenance == Provenance.LITERAL:
                return AbstractValue(Provenance.CONSTANT, value.byte_length,
                                     value.origin if value.origin in {"integer", "label"}
                                     else node.id)
            return value
        if isinstance(node, ast.Attribute):
            hit = state.imports.get(state.qualname(node)) if isinstance(
                node.value, ast.Name) and node.value.id in state.aliases else None
            if hit is not None and isinstance(hit[1], AbstractValue):  # settings.KEY
                kind = (Provenance.CONSTANT if hit[1].provenance == Provenance.LITERAL
                        else hit[1].provenance)
                return AbstractValue(kind, hit[1].byte_length, f"import:{hit[0]}")
            value = state.attribute_value(node)
            if isinstance(node.value, ast.Name) and node.value.id == "self":
                here = state.values.get(f"self.{node.attr}", UNKNOWN)  # assigned just above
                if here.provenance in STATIC_KINDS:
                    return replace(here, origin=here.origin if here.origin == "integer"
                                   else f"self.{node.attr}")
                if self._cuttable(here):
                    return here
            if (value.provenance not in STATIC_KINDS and state.sinks is not None
                    and isinstance(node.value, ast.Name) and node.value.id == "self"):
                # summaries only: lets `self._key` reaching a sink be traced back to the
                # constructor parameter stored in it (see _constructor_sinks)
                return AbstractValue(Provenance.EXTERNAL, origin=f"selfattr:{node.attr}")
            return value
        if isinstance(node, ast.Subscript):
            item = state.item_key(node)
            if item is not None:
                value = state.values.get(item, UNKNOWN)
                return (AbstractValue(Provenance.CONSTANT, value.byte_length, item)
                        if value.provenance == Provenance.LITERAL else value)
            if (isinstance(node.value, ast.Attribute) and isinstance(node.slice, ast.Constant)
                    and isinstance(node.slice.value, (str, int))):
                return state.attribute_value(node.value, node.slice.value)
            if isinstance(node.slice, ast.Slice):  # key[:16], iv[-12:] keep their provenance
                inner = self._eval(node.value, state)
                if inner.provenance in STATIC_KINDS:
                    kind = (Provenance.CONSTANT if inner.provenance == Provenance.LITERAL
                            else inner.provenance)
                    return AbstractValue(kind, None, inner.origin)
                if self._cuttable(inner):
                    return inner
            return UNKNOWN
        if isinstance(node, ast.Call):
            api = state.qualname(node.func)
            carried = self._carried(node, api, state)
            if carried is not None:
                return carried
            if api in self.SECURE_RANDOM_APIS or api.endswith((".generate_key", ".token_bytes")):
                return AbstractValue(Provenance.SECURE_RANDOM, self._requested_length(node), api)
            if api.startswith(self.WEAK_RANDOM_PREFIXES) or api in {"random", "random.randbytes"}:
                return AbstractValue(Provenance.WEAK_RANDOM, self._requested_length(node), api)
            if api in self.TIME_APIS:
                return AbstractValue(Provenance.TIME_DERIVED, None, api)
            if api in {"bytes", "bytearray"} and node.args:
                size = self._constant_int(node.args[0])
                if api == "bytearray" and size is not None:
                    return AbstractValue(Provenance.DERIVED, None, api)  # a buffer to be filled
                if size is not None or isinstance(node.args[0], ast.Constant):
                    return AbstractValue(Provenance.LITERAL, size, api)
                inner = self._eval(node.args[0], state)  # bytes(x) copies x
                return inner if inner.provenance in STATIC_KINDS or self._cuttable(
                    inner) else AbstractValue(Provenance.DERIVED, None, api)
            if api in self.ENVIRONMENT and self._positional(node, 1) is not None:
                fallback = self._eval(node.args[1], state)
                if _predictable(fallback):  # os.environ.get("SECRET_KEY", "changeme")
                    return AbstractValue(Provenance.CONSTANT, fallback.byte_length,
                                         "default:environment")
            summary = state.summary_for(node.func, api, node)
            if summary is not None and summary.returns.provenance in STATIC_KINDS:
                return summary.returns
            if summary is not None and summary.returns_param:
                given = self._eval(self._argument(node, summary.params, summary.returns_param),
                                   state)
                if given.provenance in STATIC_KINDS or self._cuttable(given):
                    return replace(given, byte_length=None)
            return AbstractValue(Provenance.DERIVED, None, api)
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Mult):
                # b"\x00" * n is predictable whatever n is
                for side, other in ((node.left, node.right), (node.right, node.left)):
                    if isinstance(side, ast.Constant) and isinstance(side.value, (bytes, str)):
                        count = self._constant_int(other)
                        return AbstractValue(
                            Provenance.LITERAL if count is not None else Provenance.CONSTANT,
                            len(side.value) * count if count is not None else None,
                            "constant_expression")
            left, right = self._eval(node.left, state), self._eval(node.right, state)
            weak = {Provenance.WEAK_RANDOM, Provenance.TIME_DERIVED}
            for side, other in ((left, right), (right, left)):
                if (isinstance(node.op, ast.Add) and side.origin == "fallback"
                        and other.provenance == Provenance.UNKNOWN):
                    return UNKNOWN  # `tag or random_tag` next to a counter that varies
            if left.provenance in weak or right.provenance in weak:
                return AbstractValue(Provenance.WEAK_RANDOM, origin="expression")
            if left.provenance in {
                Provenance.LITERAL,
                Provenance.CONSTANT,
            } and right.provenance in {Provenance.LITERAL, Provenance.CONSTANT}:
                length = None
                if (
                    isinstance(node.op, ast.Add)
                    and left.byte_length is not None
                    and right.byte_length is not None
                ):
                    length = left.byte_length + right.byte_length
                if isinstance(node.op, ast.Mult):
                    if left.byte_length is not None:
                        length = left.byte_length * (self._constant_int(node.right) or 0)
                    elif right.byte_length is not None:
                        length = right.byte_length * (self._constant_int(node.left) or 0)
                return AbstractValue(Provenance.CONSTANT, length, "constant_expression")
        return UNKNOWN

    ENVIRONMENT: ClassVar[set[str]] = {"os.environ.get", "os.getenv", "environ.get", "getenv"}
    # a parameter that holds a whole message: the IV cut from it was chosen by the sender
    MESSAGE = re.compile(r"^(?:[bds]|.*(?:data|cipher|ct|msg|message|payload|blob|buf|buffer|enc|"
                         r"encrypted|raw|token|content|body|text|packet|frame|value|input|bytes|"
                         r"stream|file|header))$", re.IGNORECASE)
    CONVERSION = re.compile(
        r"^(?:big_endian_to_int|int_to_big_endian|bytes_to_(?:int|long|hex|bytes)|long_to_bytes|"
        r"int_to_bytes|int_from_bytes|from_bytes|force_bytes|as_bytes|ensure_bytes|to_bytes|"
        r"hex_to_bytes|to_hex|encode_hex|decode_hex|\w*b64(?:en|de)code|\w*hexlify)$")

    @classmethod
    def _cuttable(cls, value: AbstractValue) -> bool:
        origin = value.origin or ""
        return (value.provenance == Provenance.EXTERNAL and origin.startswith("param:")
                and not cls.MESSAGE.match(origin.removeprefix("param:")))

    # re-encoding keeps what the bytes are made of: a constant stays constant, a weak value weak
    ENCODINGS: ClassVar[set[str]] = {
        "base64.b64encode", "base64.b64decode", "base64.urlsafe_b64encode",
        "base64.urlsafe_b64decode", "base64.b32encode", "base64.b32decode", "base64.b16encode",
        "base64.b16decode", "binascii.hexlify", "binascii.unhexlify", "binascii.b2a_hex",
        "binascii.a2b_hex", "bytes.fromhex", "codecs.encode", "codecs.decode"}
    NUMERIC_WRAPPERS: ClassVar[set[str]] = {"int", "float", "round", "abs", "math.floor",
                                            "math.trunc", "hex", "str"}

    def _carried(self, node: ast.Call, api: str, state: _AnalysisState) -> AbstractValue | None:
        """Provenance survives int()/round(), x.to_bytes(n) and struct.pack(fmt, x)."""
        weak = {Provenance.TIME_DERIVED, Provenance.WEAK_RANDOM}
        if isinstance(node.func, ast.Attribute) and node.func.attr == "to_bytes":
            inner = self._eval(node.func.value, state)
            size = self._positional(node, 0) or self._keyword(node, "length")
            length = self._constant_int(size) if size is not None else 1
            if inner.provenance in weak or inner.provenance in {Provenance.LITERAL,
                                                                 Provenance.CONSTANT}:
                kind = (Provenance.CONSTANT if inner.provenance == Provenance.LITERAL
                        else inner.provenance)
                return AbstractValue(kind, length, inner.origin)
            return None
        if api in self.NUMERIC_WRAPPERS and node.args:
            inner = self._eval(node.args[0], state)
            return AbstractValue(inner.provenance, None, inner.origin) \
                if inner.provenance in weak else None
        if api in self.ENCODINGS or (isinstance(node.func, ast.Attribute)
                                     and node.func.attr in {"encode", "decode", "hex"}
                                     and api not in self.ENCODINGS):
            inner = self._eval(node.args[0] if api in self.ENCODINGS and node.args
                               else node.func.value if isinstance(node.func, ast.Attribute)
                               else None, state)
            if inner.provenance in STATIC_KINDS or inner.provenance in weak:
                kind = (Provenance.CONSTANT if inner.provenance == Provenance.LITERAL
                        else inner.provenance)
                return AbstractValue(kind, None, inner.origin)
            return inner if self._cuttable(inner) else None
        if (len(node.args) >= 1 and self.CONVERSION.match(api.rsplit(".", 1)[-1])
                and state.summary_for(node.func, api, node) is None):
            inner = self._eval(node.args[0], state)
            if _predictable(inner) or self._cuttable(inner):
                return replace(_either([inner]), byte_length=None)
            return None
        if api == "struct.pack" and len(node.args) > 1:
            kinds = [self._eval(a, state).provenance for a in node.args[1:]]
            hit = next((k for k in kinds if k in weak), None)
            return AbstractValue(hit, None, "struct.pack") if hit else None
        return None

    @staticmethod
    def _constant_int(node: ast.expr) -> int | None:
        return (
            node.value if isinstance(node, ast.Constant) and isinstance(node.value, int) else None
        )

    def _requested_length(self, call: ast.Call) -> int | None:
        if call.args:
            return self._constant_int(call.args[0])
        for key in ("nbytes", "length"):
            value = self._keyword(call, key)
            if value:
                return self._constant_int(value)
        return None

    @staticmethod
    def _argument(call: ast.Call, params: tuple[str, ...], name: str) -> ast.expr | None:
        keyword = next((kw.value for kw in call.keywords if kw.arg == name), None)
        if keyword is not None:
            return keyword
        if name in params:
            index = params.index(name)
            if index < len(call.args) and not any(isinstance(a, ast.Starred)
                                                  for a in call.args[:index + 1]):
                return call.args[index]
        return None

    @staticmethod
    def _keyword(call: ast.Call, name: str) -> ast.expr | None:
        return next((kw.value for kw in call.keywords if kw.arg == name), None)

    @staticmethod
    def _positional(call: ast.Call, index: int) -> ast.expr | None:
        return call.args[index] if len(call.args) > index else None

    @staticmethod
    def _looks_like_key(name: str) -> bool:
        lowered = name.lower()
        return lowered in {"key", "secret_key", "encryption_key", "signing_key"}

    def _is_key_constructor(self, api: str) -> bool:
        return api in self.KEY_CONSTRUCTORS or self._aead_spec(api) is not None


def _context(value: AbstractValue, via: str | None, dispatch: str = "") -> dict[str, str]:
    context: dict[str, str] = {}
    if via:
        context["via_function"] = via
    if dispatch:
        context["dispatch"] = dispatch
    origin = value.origin or ""
    if origin.startswith("import:"):
        context["defined_in"] = origin.removeprefix("import:")
    elif origin.startswith("attr:"):
        context["attribute"] = origin.removeprefix("attr:")
    elif origin.endswith("()"):
        context["returned_by"] = origin[:-2]
    return context


class _AnalysisState:
    def __init__(self, path: str, scan_id: str, aliases: dict[str, str], *,
                 silent: bool = False) -> None:
        self.path = PurePosixPath(path).as_posix()
        self.module = module_name(self.path)
        self.scan_id = scan_id
        self.aliases = aliases
        self.silent = silent
        self.scope = "<module>"
        self.scope_prefix = ""
        self.values: dict[str, AbstractValue] = {}
        self.assignment_loop: dict[str, bool] = {}
        self.objects: dict[str, ObjectState] = {}
        self.key_purposes: dict[str, set[str]] = {}
        self.summaries: dict[str, FunctionSummary] = {}
        self.imported: dict[str, str] = {}
        self.boxes: set[str] = set()  # names with tracked items, e.g. `cfg` for cfg['key']
        self.method_index: dict[str, list[str]] = {}  # method name -> "Class.method" summaries
        self.module_assigned: set[str] = set()
        self.local_names: set[str] = set()
        self.try_bodies: set[int] = set()  # `try: AESCCM(b"x" * 16)` asks what is supported
        self.loop_tails: set[int] = set()  # last statement of each loop body, by id()
        self.globals: set[str] = set()
        self.returns: list[AbstractValue] | None = None
        self.return_items: list[tuple[AbstractValue, ...] | None] = []
        self.return_maps: list[dict[object, AbstractValue] | None] = []
        self.chosen_classes: dict[str, str] = {}
        self.sinks: dict[str, set[str]] | None = None
        self.findings: list[Finding] = []
        self._dedupe: set[tuple[str, int, str]] = set()
        self.imports: dict[str, tuple[str, object]] = {}
        self.class_bases: dict[str, tuple[str, ...]] = {}
        self.attr_values: dict[str, AbstractValue] = {}
        self.attr_objects: dict[str, str] = {}
        self.instance_types: dict[str, str] = {}
        self.literal_keys: dict[str, ast.AST] = {}
        self.settled: list[tuple[str, ast.AST]] = []
        self.fixed_bytes: set[str] = set()
        self.function_tails: set[int] = set()
        self.debugging = False  # inside `if dry_run:`, `if debug:`
        self.chained: set[str] = set()  # names that the enclosing loops give a new value
        self.guarded = ""  # `self._key` while inside `if not self._key:`
        self.mode_calls: dict[str, ast.Call] = {}

    def child_scope(self, scope: str | None = None, *, prefix: str = "",
                    silent: bool | None = None) -> _AnalysisState:
        child = _AnalysisState(self.path, self.scan_id, self.aliases,
                               silent=self.silent if silent is None else silent)
        child.values.update(self.values)
        child.summaries = self.summaries
        child.method_index = self.method_index
        child.imported = self.imported
        child.boxes = set(self.boxes)
        child.fixed_bytes = set(self.fixed_bytes)
        child.imports = self.imports
        child.class_bases = self.class_bases
        child.attr_values = self.attr_values
        child.attr_objects = self.attr_objects
        child.instance_types = dict(self.instance_types)
        child.mode_calls = dict(self.mode_calls)
        child.chosen_classes = dict(self.chosen_classes)
        child.scope = scope or self.scope
        child.scope_prefix = prefix or self.scope_prefix
        child.local_names = set(self.local_names) if prefix else set()
        # one purpose table per file (or per upload): the same key used in two functions counts
        child.key_purposes = self.key_purposes if not child.silent or self.silent else {}
        return child

    def summary_for(self, func: ast.expr, api: str,
                    call: ast.Call | None = None) -> FunctionSummary | None:
        """Only a call by name (`seal(...)`, `self.seal(...)`, `utils.seal(...)`) uses a summary;
        `AESGCM(k).encrypt(...)` must not resolve to a user function that happens to be `encrypt`.
        `self.m()` follows the base classes (also across uploaded files); `v.m()` uses the type of
        `v` when it was constructed or annotated here, else every implementation of `m` in the
        upload, and only when they all agree (class-hierarchy analysis)."""
        if isinstance(func, ast.Attribute):
            item = self.item_key(func.value)
            if item is not None and item in self.instance_types:
                return self.resolve_method(self.instance_types[item], func.attr)
        chain = func
        while isinstance(chain, ast.Attribute):
            chain = chain.value
        if (isinstance(func, ast.Attribute) and call is not None
                and isinstance(func.value, (ast.Subscript, ast.Attribute))
                and not isinstance(chain, ast.Call) and self.qualname(func) not in self.aliases
                and self.attribute_object_safe(func.value) is None
                and not (isinstance(chain, ast.Name) and chain.id in self.aliases)):
            # self._items[0].m(...), self.backend.m(...): type unknown, use every implementation
            found = self.dispatch(func.attr, call)
            if found is not None:
                return found
        if not isinstance(chain, ast.Name):
            return None
        receiver = func.value if isinstance(func, ast.Attribute) else None
        if isinstance(receiver, ast.Name) and isinstance(func, ast.Attribute):
            if receiver.id in {"self", "cls"}:
                return (self.resolve_method(self.scope_prefix[:-1], func.attr)
                        if self.scope_prefix else None)
            if receiver.id in self.instance_types:
                return self.resolve_method(self.instance_types[receiver.id], func.attr)
        direct = self.summaries.get(api)
        if direct is None and "." in api and chain.id in self.aliases:
            hit = self.imports.get(api)  # `from . import crypto; crypto.seal(...)`
            direct = hit[1] if hit is not None and isinstance(hit[1], FunctionSummary) else None
        if direct is not None or call is None:
            return direct
        if isinstance(func, ast.Name) and self.is_class(api):
            return self.resolve_method(api, "__init__")  # Box(key): constructor summary
        if (isinstance(receiver, ast.Name) and isinstance(func, ast.Attribute)
                and receiver.id not in {"int", "bytes", "bytearray", "str", "float"}
                and receiver.id not in self.aliases and receiver.id not in self.objects):
            return self.dispatch(func.attr, call)
        return None

    def is_class(self, name: str) -> bool:
        return name in self.class_bases or f"@class.{name.rsplit('.', 1)[-1]}" in self.imports

    def resolve_method(self, cls: str, method: str, depth: int = 0) -> FunctionSummary | None:
        if depth > 6 or not cls:
            return None
        if cls in self.class_bases:
            found = self.summaries.get(f"{cls}.{method}")
            if found is not None:
                return found
            bases: tuple[str, ...] = self.class_bases[cls]
        else:
            hit = self.imports.get(f"{cls}.{method}")
            if hit is not None and isinstance(hit[1], FunctionSummary):
                return hit[1]
            short = self.imports.get(f"@class.{cls.rsplit('.', 1)[-1]}")
            canonical = short[0] if short else cls
            hit = self.imports.get(f"{canonical}.{method}")
            if hit is not None and isinstance(hit[1], FunctionSummary):
                return hit[1]
            stored = self.imports.get(f"@bases.{canonical}")
            bases = stored[1] if stored and isinstance(stored[1], tuple) else ()
        for base in bases:
            found = self.resolve_method(base, method, depth + 1)
            if found is not None:
                return found
        return None

    def dispatch(self, method: str, call: ast.Call) -> FunctionSummary | None:
        indexed = self.method_index.setdefault("", [])  # names are only ever added
        for name in islice(self.summaries, len(indexed), None):
            indexed.append(name)
            owner, _, last = name.partition(".")
            if last and "." not in last and owner in self.class_bases:
                self.method_index.setdefault(last, []).append(name)
        candidates = [self.summaries[name] for name in self.method_index.get(method, [])]
        hit = self.imports.get(f"@method.{method}")
        if hit is not None and isinstance(hit[1], tuple):
            candidates.extend(hit[1])
        # `ExampleKeygen` shows how to subclass; it is not what a deployment passes in
        candidates = [s for s in candidates if not s.abstract and not re.match(
            r"(?:\w+\.)*_?(?:Example|Demo|Mock|Fake|Dummy|Stub|Test)[A-Z_]", s.name)]
        arity = len(call.args) + len(call.keywords)
        named = {k.arg for k in call.keywords if k.arg}
        accepting = [s for s in candidates if len(call.args) <= len(s.params)
                     and (s.var_kw or named <= set(s.params))]
        if named and any(len(s.params) != arity or s.params != candidates[0].params
                         for s in candidates):
            # signatures differ, but an argument passed by name lands on that name everywhere
            return FunctionSummary(
                name=method, params=(), dispatch="class_hierarchy",
                nonce_params=frozenset(p for s in accepting for p in s.nonce_params & named),
                key_params=frozenset(p for s in accepting for p in s.key_params & named),
                mac_params=frozenset(p for s in accepting for p in s.mac_params & named))
        if (not candidates or any(isinstance(a, ast.Starred) for a in call.args)
                or any(len(s.params) != arity or s.params != candidates[0].params
                       for s in candidates)):
            return None
        returned = [s.returns for s in candidates]
        returns = CryptoAnalyzer._join_returns(method, returned)
        if returns.provenance not in STATIC_KINDS and all(
                r.provenance == Provenance.SECURE_RANDOM
                or (_predictable(r) and (r.byte_length or 8) >= 8) for r in returned):
            returns = _either(returned)  # every implementation generates, one of them badly
        return FunctionSummary(
            name=method, params=candidates[0].params, dispatch="class_hierarchy",
            returns=AbstractValue(returns.provenance, returns.byte_length,
                                  f"{method}()") if returns.provenance in STATIC_KINDS else UNKNOWN,
            returns_param=(candidates[0].returns_param
                           if len({s.returns_param for s in candidates}) == 1 else ""),
            returns_map=tuple({k: (k, v) for s in candidates
                               for k, v in s.returns_map}.values()),
            # may-analysis: a constant reaching a nonce/key parameter of any implementation the
            # receiver can be is a flaw on that path; return values must agree across all
            nonce_params=frozenset.union(*(s.nonce_params for s in candidates)),
            key_params=frozenset.union(*(s.key_params for s in candidates)),
            mac_params=frozenset.union(*(s.mac_params for s in candidates)))

    def _attribute_owner(self, node: ast.Attribute) -> str | None:
        if (isinstance(node.value, ast.Name) and node.value.id in {"self", "cls"}
                and self.scope_prefix):
            return self.scope_prefix[:-1]
        if isinstance(node.value, ast.Name) and node.value.id in self.instance_types:
            return self.instance_types[node.value.id]
        return None

    def _lookup_attr(self, table: dict, cls: str, attr: str, depth: int = 0):
        if depth > 6 or cls not in self.class_bases:
            return None
        if f"{cls}.{attr}" in table:
            return table[f"{cls}.{attr}"]
        for base in self.class_bases[cls]:
            found = self._lookup_attr(table, base, attr, depth + 1)
            if found is not None:
                return found
        return None

    @staticmethod
    def item_key(node: ast.expr) -> str | None:
        """`name[const]` -> "name['k']" for a plain local/global container."""
        if (isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name)
                and isinstance(node.slice, ast.Constant)
                and isinstance(node.slice.value, (str, int))):
            return f"{node.value.id}[{node.slice.value!r}]"
        return None

    def forget_items(self, name: str) -> None:
        if name not in self.boxes:
            return
        self.boxes.discard(name)
        for key in [k for k in self.values if k.startswith(f"{name}[")]:
            del self.values[key]
        for key in [k for k in self.instance_types if k.startswith(f"{name}[")]:
            del self.instance_types[key]

    def attribute_value(self, node: ast.Attribute, item: object = None) -> AbstractValue:
        owner = self._attribute_owner(node)
        attr = node.attr if item is None else f"{node.attr}[{item!r}]"
        found = self._lookup_attr(self.attr_values, owner, attr) if owner else None
        return found if isinstance(found, AbstractValue) else UNKNOWN

    def attribute_object_safe(self, node: ast.expr) -> str | None:
        return self.attribute_object(node) if isinstance(node, ast.Attribute) else None

    def attribute_object(self, node: ast.Attribute) -> str | None:
        owner = self._attribute_owner(node)
        found = self._lookup_attr(self.attr_objects, owner, node.attr) if owner else None
        return found if isinstance(found, str) else None

    def identity(self, node: ast.expr) -> str:
        """Stable name for 'which key is this', scoped so two functions' `key` differ."""
        if isinstance(node, ast.Name):
            if node.id in self.local_names:
                return f"{self.module}:{self.scope}:{node.id}"
            if node.id in self.imported:
                return self.imported[node.id]
            return f"{self.module}.{node.id}"
        if isinstance(node, ast.Attribute):
            return f"{self.module}:{self.scope}:{self.qualname(node)}"
        return f"{self.module}:{self.scope}:expr@{getattr(node, 'lineno', 0)}"

    def merge_findings(self, child: _AnalysisState) -> None:
        for finding in child.findings:
            key = (finding.rule_id, finding.location.line, str(finding.evidence))
            if key not in self._dedupe:
                self._dedupe.add(key)
                self.findings.append(finding)

    def qualname(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return self.chosen_classes.get(node.id) or self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self.qualname(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        if isinstance(node, ast.Tuple):
            return ".".join(self.qualname(x) for x in node.elts)
        return ""

    def report(self, rule_id: str, node: ast.AST, evidence: dict[str, object],
               confidence: Confidence | None = None, status: FindingStatus | None = None) -> None:
        if self.silent:
            return
        line = getattr(node, "lineno", 1)
        key = (rule_id, line, repr(sorted(evidence.items())))
        if key in self._dedupe:
            return
        self._dedupe.add(key)
        rule = RULES[rule_id]
        self.findings.append(
            Finding(
                scan_id=self.scan_id,
                rule_id=rule.rule_id,
                category=rule.category,
                cwe_id=rule.cwe_id,
                severity=rule.severity,
                confidence=confidence or rule.confidence,
                status=status or rule.default_status,
                location=Location(path=self.path, line=line, column=getattr(node, "col_offset", 0)),
                evidence=evidence,
                recommendation=rule.recommendation,
            )
        )

    def record_key_purpose(self, identity: str, purpose: str, node: ast.AST) -> None:
        if self.silent:
            return
        purposes = self.key_purposes.setdefault(identity, set())
        purposes.add(purpose)
        if len(purposes) > 1:
            self.report(
                "KN006",
                node,
                {
                    "key_identity": identity,
                    "purposes": sorted(purposes),
                    "reason_codes": ["KEY_MULTI_PURPOSE"],
                },
            )

    def report_fixed(self, name: str, value: ast.expr, node: ast.AST) -> None:
        nonce = CryptoAnalyzer._secret_kind(name.rsplit(".", 1)[-1]) == "nonce"
        size = CryptoAnalyzer()._fixed_size(CryptoAnalyzer._decoded(value))
        self.report("KN003" if nonce else "KN001", node, {
            "name": name, "byte_length": size or None, "source_kind": "literal",
            "reason_codes": ["NONCE_LITERAL_ASSIGNED" if nonce else "KEY_LITERAL_ASSIGNED"],
            "heuristic": "key-like or nonce-like name bound to fixed bytes of that size"},
            confidence=Confidence.MEDIUM)

    def in_test(self) -> bool:
        """Test files, and test functions kept next to the code they test."""
        return self.is_test_file() or bool(re.match(r"(?:.*\.)?(?:_*test_|_*self_?test|Test)",
                                                    self.scope))

    def is_test_file(self) -> bool:
        path = PurePosixPath(self.path)
        return (bool({"tests", "test", "testing"} & set(path.parts[:-1]))
                or path.name.startswith("test_") or path.name.endswith("_test.py")
                or path.name in {"conftest.py", "tests.py"})

    def finish(self) -> None:
        # the name/size heuristic is not applied to test code, where fixed vectors are expected;
        # sink-based rules still are
        notes = [*self.settled, *self.literal_keys.items()]
        for name, node in ([] if self.in_test() else notes):
            self.report_fixed(name, node.value, node)  # type: ignore[attr-defined]
        self.literal_keys.clear()
        self.settled.clear()
        for name, obj in self.objects.items():
            if (obj.decrypted_line is not None and not obj.verified
                    and obj.api.endswith(("AES.new", "ChaCha20_Poly1305.new"))):
                fake = ast.Pass(lineno=obj.decrypted_line, col_offset=0)
                self.report(  # only modes that have a tag (see _track_object)
                    "KN005",
                    fake,
                    {"object": name, "api": obj.api, "reason_codes": ["DECRYPT_WITHOUT_VERIFY"]},
                )


def digest_source(source: str) -> str:
    return "sha256:" + hashlib.sha256(source.encode("utf-8", errors="replace")).hexdigest()
