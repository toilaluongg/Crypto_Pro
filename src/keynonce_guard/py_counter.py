"""KN036: an AEAD nonce taken from a counter that lives only in process memory.

After a restart, or in a second worker, such a counter starts over under the same key. Session
protocols (TLS, SSH, Noise) also count from zero, correctly, because each session has a fresh key.
A finding therefore needs evidence that the key can outlive the counter:

* the counter belongs to the process (module global or class attribute) while the key comes from
  outside this file, or
* the counter belongs to an object whose key is read from a file, the environment or a key store.

Anything the lookup cannot resolve (another nonce part, state loaded from somewhere) is silent.
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterator

from .py_policy import MAX_DEPTH, ValueIndex, _argument, _Function, _parameters

AEAD = ("AESGCM", "ChaCha20Poly1305", "AESCCM", "AESOCB3")
FRESH_KEY = {"urandom", "token_bytes", "generate_key", "get_random_bytes", "derive", "exchange",
             "expand", "HKDF", "hkdf", "derive_key"}
STORED_KEY = {"getenv", "read", "read_bytes", "read_text", "get_password", "get_secret",
              "get_secret_value", "load_key", "decrypt"}
CONVERSIONS = {"to_bytes", "encode", "rjust", "zfill", "ljust", "pack", "int", "str", "bytes",
               "fromhex", "hex", "format", "digest", "join"}


class CounterNonces:
    def __init__(self, tree: ast.Module, index: ValueIndex, qualname: Callable[[ast.AST], str]
                 ) -> None:
        self.tree, self.index, self.qualname = tree, index, qualname
        self.grows: set[str] = set()       # attributes and names that are incremented
        self.shared: set[str] = set()      # ... through the class, the module or `global`
        self.globals = {n for g in ast.walk(tree) if isinstance(g, ast.Global) for n in g.names}
        self.class_level = {t.id for c in index.classes.values() for s in c.body
                            if isinstance(s, (ast.Assign, ast.AnnAssign))
                            for t in (s.targets if isinstance(s, ast.Assign) else [s.target])
                            if isinstance(t, ast.Name)}
        self.writes: dict[str, list[ast.expr]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Add):
                self._grow(node.target)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                    self._write(target, node.value)

    def _write(self, target: ast.expr, value: ast.expr) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self._write(item, value)  # not a plain constant: makes the name unresolved
            return
        name = self._name(target)
        if name is None:
            return
        if (isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add)
                and name in (self._name(value.left), self._name(value.right))):
            self._grow(target)
            return
        self.writes.setdefault(name, []).append(value)
        if isinstance(value, ast.Call) and self.qualname(value.func) == "itertools.count":
            home = self.index.scope(target)
            self.grows.add(name)
            if isinstance(home, (ast.Module, ast.ClassDef)):
                self.shared.add(name)

    @staticmethod
    def _name(node: ast.expr) -> str | None:
        return node.id if isinstance(node, ast.Name) else (
            node.attr if isinstance(node, ast.Attribute) else None)

    def _grow(self, target: ast.expr) -> None:
        if isinstance(target, ast.Attribute):
            self.grows.add(target.attr)
            owner = target.value
            if isinstance(owner, ast.Name) and (owner.id == "cls" or owner.id in self.index.classes):
                self.shared.add(target.attr)
        elif isinstance(target, ast.Name) and target.id in self.globals:
            self.grows.add(target.id)
            self.shared.add(target.id)

    def _counter(self, node: ast.expr) -> str | None:
        """The counter this expression reads, if every other write to it is a constant start."""
        name = self._name(node)
        if name not in self.grows or (isinstance(node, ast.Name) and name not in self.shared):
            return None
        starts = self.writes.get(name, [])
        fixed = all((isinstance(v, ast.Constant) and type(v.value) is int)
                    or (isinstance(v, ast.Call) and self.qualname(v.func) == "itertools.count"
                        and all(isinstance(a, ast.Constant) for a in v.args)) for v in starts)
        return name if starts and fixed else None

    def _parts(self, node: ast.expr | None, depth: int = 0) -> Iterator[str | None]:
        """Counters the value is built from; None for a part that is not understood."""
        if depth > MAX_DEPTH:
            yield None
            return
        if node is None or isinstance(node, ast.Constant):
            return
        counter = self._counter(node) if isinstance(node, (ast.Name, ast.Attribute)) else None
        if counter:
            yield counter
        elif isinstance(node, ast.Name):
            yield from self._variable(node, depth)
        elif isinstance(node, ast.Attribute):
            known = self.writes.get(node.attr, [])
            if not known or not all(isinstance(v, ast.Constant) for v in known):
                yield None
        elif isinstance(node, ast.BinOp):
            yield from self._parts(node.left, depth + 1)
            yield from self._parts(node.right, depth + 1)
        elif isinstance(node, ast.Subscript):
            yield from self._parts(node.value, depth + 1)
        elif isinstance(node, (ast.Tuple, ast.List)):
            for item in node.elts:
                yield from self._parts(item, depth + 1)
        elif isinstance(node, ast.JoinedStr):
            for item in node.values:
                yield from self._parts(item, depth + 1)
        elif isinstance(node, ast.FormattedValue):
            yield from self._parts(node.value, depth + 1)
        elif isinstance(node, ast.Call):
            yield from self._call(node, depth)
        else:
            yield None

    def _variable(self, node: ast.Name, depth: int) -> Iterator[str | None]:
        home = self.index.scope(node)
        entries = [e for e in self.index.assigned.get((home, node.id), []) if e[0] <= node.lineno]
        if entries:
            for _, _, value in entries:
                if value is None:
                    yield None
                else:
                    yield from self._parts(value, depth + 1)
        elif isinstance(home, _Function) and node.id in _parameters(home):
            position = _parameters(home).index(node.id)
            method = isinstance(self.index.scope(home), ast.ClassDef)
            calls = self.index.calls.get(home.name, [])
            if not calls or len(self.index.functions[home.name]) > 1:
                yield None
            for call in calls:
                value = _argument(call, position - method, node.id)
                if value is None:
                    yield None
                else:
                    yield from self._parts(value, depth + 1)
        else:
            constant = self.index.assigned.get((self.tree, node.id), [])
            if not constant or not all(isinstance(v, ast.Constant) for _, _, v in constant):
                yield None

    def _call(self, node: ast.Call, depth: int) -> Iterator[str | None]:
        name = self._name(node.func) or ""
        local = self.index.functions.get(name, [])
        if name == "next" and isinstance(node.func, ast.Name) and node.args:
            yield from self._parts(node.args[0], depth + 1)
        elif name in CONVERSIONS and not local:
            if isinstance(node.func, ast.Attribute) and name != "pack":
                yield from self._parts(node.func.value, depth + 1)
            for value in node.args:
                yield from self._parts(value, depth + 1)
        elif len(local) == 1:
            returns = [r for r in ast.walk(local[0]) if isinstance(r, ast.Return)
                       and self.index.scope(r) is local[0]]
            if not returns:
                yield None
            for item in returns:
                yield from self._parts(item.value, depth + 1)
        else:
            yield None

    def _key_origin(self, key: ast.expr | None) -> str:
        """"fresh" (made or derived here), "stored" (survives the process), "constant", "given"."""
        found = "given"
        for value in self.index.values(key):
            if isinstance(value, ast.Constant) and isinstance(value.value, (bytes, str)):
                return "constant"
            for item in ast.walk(value):
                name = self._name(item.func) if isinstance(item, ast.Call) else None
                if name in FRESH_KEY:
                    return "fresh"
                if name in STORED_KEY or (isinstance(item, ast.Attribute)
                                          and item.attr == "environ"):
                    found = "stored"
        return found

    def _sinks(self) -> Iterator[tuple[ast.Call, ast.expr, ast.expr | None, str]]:
        for node in ast.walk(self.tree):
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Attribute) and node.func.attr == "encrypt" \
                    and len(node.args) >= 2:
                for made in self.index.values(node.func.value):
                    api = self.qualname(made.func) if isinstance(made, ast.Call) else ""
                    if api.rsplit(".", 1)[-1] in AEAD:
                        yield node, node.args[0], _argument(made, 0, "key"), api
            elif self.qualname(node.func).endswith((".AES.new", "AES.new")):
                mode = _argument(node, 1, "mode")
                nonce = _argument(node, None, "nonce")
                if (nonce is not None and isinstance(mode, ast.Attribute)
                        and mode.attr in ("MODE_GCM", "MODE_CCM", "MODE_OCB", "MODE_EAX")):
                    yield node, nonce, _argument(node, 0, "key"), "AES.new"

    def find(self) -> Iterator[tuple[ast.Call, dict[str, object]]]:
        if not self.grows:
            return
        for node, nonce, key, api in self._sinks():
            parts = set(self._parts(nonce))
            if not parts or None in parts:
                continue
            origin = self._key_origin(key)
            shared = bool(parts & self.shared)
            if origin == "fresh" or (origin == "given" and not shared):
                continue
            yield node, {"api": api, "counter": ", ".join(sorted(p for p in parts if p)),
                         "counter_scope": "process" if shared else "object",
                         "key_origin": origin, "reason_codes": ["NONCE_COUNTER_NOT_PERSISTED"]}
