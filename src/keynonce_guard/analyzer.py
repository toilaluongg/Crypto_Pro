from __future__ import annotations

import ast
import hashlib
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import PurePosixPath
from typing import ClassVar

from .models import Finding, Location
from .rules import RULES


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


@dataclass
class ModuleExports:
    module: str
    values: dict[str, AbstractValue]
    functions: dict[str, FunctionSummary]


def module_name(path: str) -> str:
    parts = list(PurePosixPath(path.replace("\\", "/")).with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def import_index(exports: Iterable[ModuleExports]) -> dict[str, tuple[str, object]]:
    """Map every importable dotted name (any module-path suffix) to its canonical name + value."""
    index: dict[str, tuple[str, object]] = {}
    for item in exports:
        pieces = item.module.split(".")
        suffixes = {".".join(pieces[i:]) for i in range(len(pieces))} if item.module else set()
        for kind in (item.values, item.functions):
            for name, value in kind.items():
                canonical = f"{item.module}.{name}"
                for suffix in suffixes:
                    index.setdefault(f"{suffix}.{name}", (canonical, value))
    return index


class CryptoAnalyzer:
    version = "0.1.0"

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
        tree = ast.parse(source, filename=path)
        state = self._prepare(tree, path, scan_id, imports, silent=False)
        if purposes is not None:
            state.key_purposes = purposes
        self._walk_statements(tree.body, state, in_loop=False, module_level=True)
        state.finish()
        return state.findings

    def summarize(self, source: str, path: str,
                  imports: dict[str, tuple[str, object]] | None = None) -> ModuleExports:
        """Module-level constants/random values and function summaries other files can import."""
        tree = ast.parse(source, filename=path)
        state = self._prepare(tree, path, "summary", imports, silent=True)
        self._walk_statements(tree.body, state, in_loop=False, module_level=True)
        values = {name: value for name, value in state.values.items()
                  if name in state.module_assigned and value.provenance in STATIC_KINDS}
        local = {name: s for name, s in state.summaries.items() if "." not in name}
        return ModuleExports(module_name(path), values, local)

    def _prepare(self, tree: ast.Module, path: str, scan_id: str,
                 imports: dict[str, tuple[str, object]] | None, *, silent: bool) -> _AnalysisState:
        aliases = self._aliases(tree)
        state = _AnalysisState(path, scan_id, aliases, silent=silent)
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

    def _compute_summaries(self, body: list[ast.stmt], state: _AnalysisState) -> None:
        functions = self._function_nodes(body)
        for _ in range(3):  # helpers calling helpers: iterate to a fixed point (bounded)
            changed = False
            for name, node in functions:
                child = state.child_scope(scope=name, silent=True)
                params = self._seed_params(node, child, state, for_summary=True)
                child.returns = []
                child.sinks = {"nonce": set(), "key": set()}
                self._walk_statements(node.body, child, in_loop=False, module_level=False)
                summary = FunctionSummary(
                    name=name, params=params, returns=self._join_returns(name, child.returns),
                    nonce_params=frozenset(child.sinks["nonce"]),
                    key_params=frozenset(child.sinks["key"]))
                if state.summaries.get(name) != summary:
                    state.summaries[name] = summary
                    changed = True
            if not changed:
                break

    @staticmethod
    def _join_returns(name: str, returns: list[AbstractValue]) -> AbstractValue:
        if not returns or any(r.provenance not in STATIC_KINDS for r in returns):
            return UNKNOWN
        kinds = {Provenance.CONSTANT if r.provenance == Provenance.LITERAL else r.provenance
                 for r in returns}
        if len(kinds) != 1:
            return UNKNOWN
        lengths = {r.byte_length for r in returns}
        return AbstractValue(kinds.pop(), lengths.pop() if len(lengths) == 1 else None,
                             f"{name}()")

    def _seed_params(self, node: ast.AST, child: _AnalysisState, state: _AnalysisState, *,
                     for_summary: bool = False) -> tuple[str, ...]:
        args = node.args  # type: ignore[attr-defined]
        positional = [*args.posonlyargs, *args.args]
        for arg in [*positional, *args.kwonlyargs]:
            child.values[arg.arg] = AbstractValue(Provenance.EXTERNAL, origin=f"param:{arg.arg}")
            child.local_names.add(arg.arg)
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
                if value.provenance in {Provenance.LITERAL, Provenance.CONSTANT}:
                    child.values[arg.arg] = AbstractValue(Provenance.CONSTANT, value.byte_length,
                                                          f"default:{arg.arg}")
        names = tuple(a.arg for a in positional)
        return names[1:] if names[:1] in {("self",), ("cls",)} else names

    def _aliases(self, tree: ast.AST) -> dict[str, str]:
        aliases: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for item in node.names:
                    aliases[item.asname or item.name.split(".")[0]] = item.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                for item in node.names:
                    aliases[item.asname or item.name] = f"{node.module}.{item.name}"
        return aliases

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
                self._walk_statements(node.body, child, in_loop=False, module_level=False)
                child.finish()
                state.merge_findings(child)
                continue
            if isinstance(node, ast.ClassDef):
                # methods used to be skipped entirely; walk them as functions of the class
                inner = state.child_scope(scope=state.scope, prefix=f"{node.name}.")
                self._walk_statements(node.body, inner, in_loop=False, module_level=False)
                state.merge_findings(inner)
                continue
            if isinstance(node, ast.Return):
                if state.returns is not None:
                    state.returns.append(self._eval(node.value, state))
                if node.value is not None:
                    self._inspect_expr(node.value, state, in_loop=in_loop)
                continue
            if isinstance(node, ast.Global):
                state.local_names.difference_update(node.names)
                state.globals.update(node.names)
                continue
            if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
                self._walk_statements(node.body, state, in_loop=True, module_level=False)
                self._walk_statements(node.orelse, state, in_loop=in_loop, module_level=False)
                continue
            if isinstance(node, ast.If):
                self._walk_statements(node.body, state, in_loop=in_loop, module_level=False)
                self._walk_statements(node.orelse, state, in_loop=in_loop, module_level=False)
                continue
            if isinstance(node, ast.Try):
                self._check_invalid_tag_handler(node, state)
                self._walk_statements(node.body, state, in_loop=in_loop, module_level=False)
                for handler in node.handlers:
                    self._walk_statements(handler.body, state, in_loop=in_loop, module_level=False)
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
                    if isinstance(target, ast.Name):
                        state.values[target.id] = value
                        state.assignment_loop[target.id] = in_loop
                        if module_level:
                            state.module_assigned.add(target.id)
                        elif target.id not in state.globals:
                            state.local_names.add(target.id)
                        if (
                            module_level
                            and self._looks_like_key(target.id)
                            and value.provenance != Provenance.SECURE_RANDOM
                        ):
                            state.report(
                                "KN006",
                                node,
                                {"reason_codes": ["MODULE_LEVEL_KEY"], "name": target.id},
                            )
                        if isinstance(value_node, ast.Call):
                            self._track_object(target.id, value_node, state)
                self._inspect_expr(value_node, state, in_loop=in_loop)
                continue
            if isinstance(node, ast.Expr):
                self._inspect_expr(node.value, state, in_loop=in_loop)
            else:
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.expr):
                        self._inspect_expr(child, state, in_loop=in_loop)

    def _track_object(self, name: str, call: ast.Call, state: _AnalysisState) -> None:
        api = state.qualname(call.func)
        if self._is_key_constructor(api) and call.args:
            state.objects[name] = ObjectState(
                api=api, key=self._eval(call.args[0], state), line=call.lineno,
                key_ref=state.identity(call.args[0]),
            )
        elif api.endswith("AES.new") and call.args:
            nonce_node = self._keyword(call, "nonce")
            state.objects[name] = ObjectState(
                api=api,
                key=self._eval(call.args[0], state),
                nonce=self._eval(nonce_node, state) if nonce_node else UNKNOWN,
                line=call.lineno,
                key_ref=state.identity(call.args[0]),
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
        if short in self.HAZMAT_MODES:
            iv = self._positional(node, 0) or self._keyword(node, "initialization_vector") \
                or self._keyword(node, "nonce")
            if iv is not None:
                self._check_nonce(iv, node, short, state, in_loop=in_loop)
        elif short in self.HAZMAT_KEYED:
            key = self._positional(node, 0) or self._keyword(node, "key")
            if key is not None:
                self._check_key(key, node, short, state)
            nonce = self._positional(node, 1) or self._keyword(node, "nonce")
            if short == "algorithms.ChaCha20" and nonce is not None:
                self._check_nonce(nonce, node, short, state, in_loop=in_loop)

    def _inspect_expr(self, expr: ast.expr, state: _AnalysisState, *, in_loop: bool) -> None:
        for node in ast.walk(expr):
            if not isinstance(node, ast.Call):
                continue
            api = state.qualname(node.func)
            self._hazmat(node, api, state, in_loop=in_loop)
            if self._is_key_constructor(api) and node.args:
                self._check_key(node.args[0], node, api, state)
            elif api.endswith("AES.new") and node.args:
                self._check_key(node.args[0], node, api, state)
                nonce_node = self._keyword(node, "nonce") or self._positional(node, 2)
                if nonce_node:
                    self._check_nonce(nonce_node, node, api, state, in_loop=in_loop)

            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                obj = state.objects.get(node.func.value.id)
                if obj:
                    method = node.func.attr
                    if method == "encrypt" and node.args:
                        self._check_nonce(
                            node.args[0], node, f"{obj.api}.encrypt", state, in_loop=in_loop
                        )
                        state.record_key_purpose(obj.key_ref, "encryption", node)
                    elif method == "decrypt":
                        obj.decrypted_line = node.lineno
                    elif method in {"verify", "decrypt_and_verify"}:
                        obj.verified = True
                    elif method == "sign":
                        state.record_key_purpose(obj.key_ref, "signing", node)

            summary = state.summary_for(node.func, api)
            if summary is not None:
                for param in summary.nonce_params:
                    arg = self._argument(node, summary.params, param)
                    if arg is not None:
                        self._check_nonce(arg, node, f"{summary.name}()", state, in_loop=in_loop,
                                          via=summary.name)
                for param in summary.key_params:
                    arg = self._argument(node, summary.params, param)
                    if arg is not None:
                        self._check_key(arg, node, f"{summary.name}()", state, via=summary.name)

            # High-level AEAD APIs are commonly used as a one-shot chain, for example
            # AESGCM(key).encrypt(nonce, data, aad), without assigning the object first.
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Call):
                constructor = node.func.value
                constructor_api = state.qualname(constructor.func)
                if (
                    self._is_key_constructor(constructor_api)
                    and constructor.args
                    and node.func.attr == "encrypt"
                    and node.args
                ):
                    self._check_nonce(
                        node.args[0],
                        node,
                        f"{constructor_api}.encrypt",
                        state,
                        in_loop=in_loop,
                    )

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

    def _check_key(
        self, value_node: ast.expr, node: ast.AST, api: str, state: _AnalysisState,
        *, via: str | None = None,
    ) -> None:
        value = self._eval(value_node, state)
        if value.origin and value.origin.startswith("param:") and state.sinks is not None:
            state.sinks["key"].add(value.origin.removeprefix("param:"))
        context = _context(value, via)
        if value.provenance in {Provenance.LITERAL, Provenance.CONSTANT}:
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
    ) -> None:
        value = self._eval(value_node, state)
        if value.origin and value.origin.startswith("param:") and state.sinks is not None:
            state.sinks["nonce"].add(value.origin.removeprefix("param:"))
        context = _context(value, via)
        reason: list[str] = []
        if value.provenance in {Provenance.LITERAL, Provenance.CONSTANT}:
            reason.append("NONCE_CONSTANT_DEFAULT_ARGUMENT"
                          if (value.origin or "").startswith("default:") else "NONCE_CONSTANT")
        if (
            isinstance(value_node, ast.Name)
            and in_loop
            and not state.assignment_loop.get(value_node.id, False)
        ):
            reason.append("NONCE_LOOP_INVARIANT")
        if reason:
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
        required = 12 if "AESGCM" in api or "ChaCha20Poly1305" in api else None
        if required and value.byte_length is not None and value.byte_length != required:
            state.report(
                "KN008",
                node,
                {
                    "api": api,
                    "observed_length": value.byte_length,
                    "required_length": required,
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
                    if name in cls.AUTH_CALLS:
                        return True
        return False

    def _check_invalid_tag_handler(self, node: ast.Try, state: _AnalysisState) -> None:
        """A failed tag/MAC check must stop processing. InvalidTag/InvalidSignature are crypto by
        definition; ValueError counts only when the try block decrypts or verifies (pycryptodome
        raises ValueError on MAC failure). Re-trying the decryption in the handler (key rotation)
        is fail-closed, since the retry raises on failure, and so is `ok = False` (a verifier that
        reports failure to its caller)."""
        for handler in node.handlers:
            if handler.type is None:
                continue
            name = state.qualname(handler.type)
            crypto_exc = name.endswith(("InvalidTag", "InvalidSignature"))
            if not crypto_exc and not (name.endswith("ValueError")
                                       and self._calls_auth(node.body)):
                continue
            signals_failure = all(isinstance(s, ast.Assign) and isinstance(s.value, ast.Constant)
                                  and s.value.value is False for s in handler.body)
            fail_closed = (any(isinstance(x, (ast.Raise, ast.Return)) for x in ast.walk(handler))
                           or self._calls_auth(handler.body) or signals_failure)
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
            length = len(node.value) if isinstance(node.value, (bytes, str)) else None
            return AbstractValue(Provenance.LITERAL, length, "literal")
        if isinstance(node, ast.Name):
            value = state.values.get(node.id, UNKNOWN)
            if value.provenance == Provenance.LITERAL:
                return AbstractValue(Provenance.CONSTANT, value.byte_length, node.id)
            return value
        if isinstance(node, ast.Call):
            api = state.qualname(node.func)
            if api in self.SECURE_RANDOM_APIS or api.endswith((".generate_key", ".token_bytes")):
                return AbstractValue(Provenance.SECURE_RANDOM, self._requested_length(node), api)
            if api.startswith(self.WEAK_RANDOM_PREFIXES) or api in {"random", "random.randbytes"}:
                return AbstractValue(Provenance.WEAK_RANDOM, self._requested_length(node), api)
            if api in self.TIME_APIS:
                return AbstractValue(Provenance.TIME_DERIVED, None, api)
            if api in {"bytes", "bytearray"} and node.args:
                size = self._constant_int(node.args[0])
                if size is not None or isinstance(node.args[0], ast.Constant):
                    return AbstractValue(Provenance.LITERAL, size, api)
                inner = self._eval(node.args[0], state)  # bytes(x) copies x
                return inner if inner.provenance in STATIC_KINDS else AbstractValue(
                    Provenance.DERIVED, None, api)
            summary = state.summary_for(node.func, api)
            if summary is not None and summary.returns.provenance in STATIC_KINDS:
                return summary.returns
            return AbstractValue(Provenance.DERIVED, None, api)
        if isinstance(node, ast.BinOp):
            left, right = self._eval(node.left, state), self._eval(node.right, state)
            weak = {Provenance.WEAK_RANDOM, Provenance.TIME_DERIVED}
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
        return api in self.KEY_CONSTRUCTORS or api.endswith((".AESGCM", ".ChaCha20Poly1305"))


def _context(value: AbstractValue, via: str | None) -> dict[str, str]:
    context: dict[str, str] = {}
    if via:
        context["via_function"] = via
    origin = value.origin or ""
    if origin.startswith("import:"):
        context["defined_in"] = origin.removeprefix("import:")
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
        self.module_assigned: set[str] = set()
        self.local_names: set[str] = set()
        self.globals: set[str] = set()
        self.returns: list[AbstractValue] | None = None
        self.sinks: dict[str, set[str]] | None = None
        self.findings: list[Finding] = []
        self._dedupe: set[tuple[str, int, str]] = set()

    def child_scope(self, scope: str | None = None, *, prefix: str = "",
                    silent: bool | None = None) -> _AnalysisState:
        child = _AnalysisState(self.path, self.scan_id, self.aliases,
                               silent=self.silent if silent is None else silent)
        child.values.update(self.values)
        child.summaries = self.summaries
        child.imported = self.imported
        child.scope = scope or self.scope
        child.scope_prefix = prefix or self.scope_prefix
        child.local_names = set(self.local_names) if prefix else set()
        # one purpose table per file (or per upload): the same key used in two functions counts
        child.key_purposes = self.key_purposes if not child.silent or self.silent else {}
        return child

    def summary_for(self, func: ast.expr, api: str) -> FunctionSummary | None:
        """Only a call by name (`seal(...)`, `self.seal(...)`, `utils.seal(...)`) uses a summary;
        `AESGCM(k).encrypt(...)` must not resolve to a user function that happens to be `encrypt`."""
        chain = func
        while isinstance(chain, ast.Attribute):
            chain = chain.value
        if not isinstance(chain, ast.Name):
            return None
        if api.startswith(("self.", "cls.")):
            return (self.summaries.get(self.scope_prefix + api.split(".", 1)[1])
                    if self.scope_prefix else None)
        return self.summaries.get(api)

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
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self.qualname(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        if isinstance(node, ast.Tuple):
            return ".".join(self.qualname(x) for x in node.elts)
        return ""

    def report(self, rule_id: str, node: ast.AST, evidence: dict[str, object]) -> None:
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
                confidence=rule.confidence,
                status=rule.default_status,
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

    def finish(self) -> None:
        for name, obj in self.objects.items():
            if obj.decrypted_line is not None and not obj.verified and obj.api.endswith("AES.new"):
                fake = ast.Pass(lineno=obj.decrypted_line, col_offset=0)
                self.report(
                    "KN005",
                    fake,
                    {"object": name, "api": obj.api, "reason_codes": ["DECRYPT_WITHOUT_VERIFY"]},
                )


def digest_source(source: str) -> str:
    return "sha256:" + hashlib.sha256(source.encode("utf-8", errors="replace")).hexdigest()
