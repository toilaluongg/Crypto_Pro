"""Protocol steps left out or done in the wrong order, in Python: an ECDH secret used as a key as it
is, one pad for two messages, padding removed before the MAC is checked, a peer's Diffie-Hellman value
used unchecked.

Like py_logic.py, a finding needs both halves of the mistake in one function or class, and a check
that the code does make, or a helper named like one, keeps it silent.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator

from .py_logic import AEAD, Found, LogicChecks
from .py_policy import _argument, _Function, _parameters, _words

XOR = re.compile(r"(?:^|[._])(?:xor|strxor|bxor|xor_?bytes|bytes_?xor|byte_?xor|xor_?strings?)$",
                 re.IGNORECASE)
UNPAD = re.compile(r"(?:^|[._])(?:unpad\w*|unpadder|remove_?padding|strip_?padding|pkcs7_?unpad\w*)$",
                   re.IGNORECASE)
CHECKS = re.compile(r"mac|verif|valid|check|auth|assert|ensure|tag", re.IGNORECASE)
MAC = re.compile(r"mac|tag|digest|signature|sig\b", re.IGNORECASE)
PEER = {"pub", "public", "peer", "other", "their", "theirs", "remote", "client", "server", "received",
        "partner", "bob", "alice"}


class ProtocolChecks(LogicChecks):
    def find(self) -> Iterator[Found]:
        yield from super().find()
        yield from self._shared_secrets()
        yield from self._pads()
        yield from self._mac_order()
        yield from self._diffie_hellman()

    # ------------------------------------------------------------------ ECDH output as the key
    def _shared_secrets(self) -> Iterator[Found]:
        """The x-coordinate is not uniform, and nothing ties the key to the handshake (RFC 7748, 6.1)."""
        if not any(isinstance(n, ast.ImportFrom) and "asymmetric" in f"{n.module}.{n.names[0].name}"
                   for n in ast.walk(self.index.tree)):
            return
        told = set()
        uses = [(call, key, api) for call, key, _, api in self._encryptions()]
        uses += [(c, key, self.qualname(c.func)) for c in self.calls
                 if f"{self.qualname(c.func)}()".endswith(AEAD) and (key := _argument(c, 0, "key"))]
        for call, key, api in uses:
            made = {id(m): m for v in self._latest(key) if (m := self._agreed(v))}
            if made and not told & made.keys():
                told |= made.keys()
                yield "KN033", call, {"api": api, "reason_codes": ["SHARED_SECRET_USED_AS_KEY"]}

    def _latest(self, node: ast.expr) -> list[ast.expr]:
        """What a name may hold at this line: `key = exchange()` is gone after `key = derive(key)`
        unless the second one sits in a branch that need not run."""
        made = [(line, value) for line, _, value in self.index.assigned.get(
            (self.index.scope(node), getattr(node, "id", "")), []) if line < node.lineno and value]
        above = {id(n) for n in self._above(node)}
        for at in range(len(made) - 1, 0, -1):
            block = next(p for p in self._above(made[at][1]) if hasattr(p, "body"))
            if id(block) in above or block is self.index.scope(node):
                return [v for _, value in made[at:] for v in self.index.values(value)]
        return self.index.values(node)

    def _agreed(self, value: ast.expr | None) -> ast.Call | None:
        while isinstance(value, ast.Subscript) and isinstance(value.slice, ast.Slice):
            value = self._one(value.value)
        return value if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) \
            and value.func.attr == "exchange" and 1 <= len(value.args) <= 2 else None

    # ------------------------------------------------------------------ one pad, two messages
    def _xors(self) -> Iterator[tuple[ast.AST, ast.Name, ast.Name]]:
        """`bytes(a ^ b for a, b in zip(m, pad))` and `xor(m, pad)`, with both sides named."""
        for node in ast.walk(self.index.tree):
            given: list[ast.expr] = []
            if isinstance(node, (ast.GeneratorExp, ast.ListComp)) and len(node.generators) == 1 \
                    and isinstance(node.elt, ast.BinOp) and isinstance(node.elt.op, ast.BitXor):
                source = node.generators[0].iter
                if isinstance(source, ast.Call) and self.qualname(source.func) == "zip":
                    given = source.args
            elif isinstance(node, ast.Call) and XOR.search(self.qualname(node.func)):
                given = node.args
            if len(given) == 2 and all(isinstance(g, ast.Name) for g in given):
                yield node, given[0], given[1]

    def _pads(self) -> Iterator[Found]:
        used: dict[tuple[ast.AST, str], list[tuple[ast.AST, str]]] = {}
        for node, one, other in self._xors():
            home = self.index.scope(node)
            for pad, message in ((other, one), (one, other)):
                made = self.index.assigned.get((home, pad.id), [])
                if len(made) != 1 or not isinstance(made[0][2], ast.Call) or not self._random(pad) \
                        or self._random(message):
                    continue
                if self._repeats(node, {pad.id}) and not self._repeats(node, {message.id}):
                    yield "KN004", node, self._reuse("XOR", "PAD_REUSED_IN_FUNCTION")
                    break
                used.setdefault((home, pad.id), []).append((node, message.id))
                break
        for (home, _), group in used.items():
            group.sort(key=lambda s: s[0].lineno)
            for i, (second, message) in enumerate(group):
                # `c = m ^ pad` then `c ^ pad` takes the pad off again
                made = [v for _, _, v in self.index.assigned.get((home, message), [])]
                earlier = {id(n) for n, _ in group[:i]}
                undone = any(id(n) in earlier for v in made if v is not None for n in ast.walk(v))
                if not undone and any(name != message and self._both_run(first, second)
                                      for first, name in group[:i]):
                    yield "KN004", second, self._reuse("XOR", "PAD_REUSED_IN_FUNCTION")

    # ------------------------------------------------------------------ padding before the MAC
    def _cbc_decrypts(self) -> Iterator[ast.Call]:
        for call in self.calls:
            if not isinstance(call.func, ast.Attribute) \
                    or call.func.attr not in ("decryptor", "decrypt"):
                continue
            made = self._one(call.func.value)
            if isinstance(made, ast.Call) and len(made.args) > 1 and any(
                    n.endswith(("modes.CBC()", "MODE_CBC")) for n in self.checks._names(made.args[1])):
                yield call

    def _mac_order(self) -> Iterator[Found]:
        done = set()
        for decrypt in self._cbc_decrypts():
            home = self.index.scope(decrypt)
            if home in done or not isinstance(home, _Function):
                continue
            unpads = [n for n in ast.walk(home) if self._unpads(n) and n.lineno >= decrypt.lineno]
            macs = [n for n in ast.walk(home) if isinstance(n, ast.Call) and self._checks_mac(n)]
            if not unpads or not macs:
                continue
            unpad = min(unpads, key=lambda n: n.lineno)
            # a MAC checked earlier, here or by a helper, makes this the right order
            before = any(isinstance(n, ast.Call) and n.lineno < unpad.lineno and CHECKS.search(
                self.qualname(n.func).rsplit(".", 1)[-1]) for n in ast.walk(home))
            if before or not all(m.lineno > unpad.lineno and self._both_run(unpad, m) for m in macs):
                continue
            done.add(home)
            padding, mac = self._answer(unpad, ast.Try), self._answer(macs[0], ast.If)
            if padding and mac and padding != mac:
                yield "KN014", unpad, {"api": "CBC", "reason_codes": ["PADDING_ERROR_TOLD_APART"]}
            else:
                yield "KN044", decrypt, {"api": "CBC", "reason_codes": ["PADDING_BEFORE_MAC_CHECK"]}

    def _unpads(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Call):
            return UNPAD.search(self.qualname(node.func)) is not None
        # data[:-data[-1]] and data[:-ord(data[-1:])]
        return isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice) \
            and isinstance(node.slice.upper, ast.UnaryOp) and isinstance(node.slice.upper.op, ast.USub) \
            and not isinstance(node.slice.upper.operand, ast.Constant) \
            and any(isinstance(n, ast.Subscript) for n in ast.walk(node.slice.upper))

    def _checks_mac(self, call: ast.Call) -> bool:
        name = self.qualname(call.func)
        if name.endswith(("compare_digest", "constant_time.bytes_eq")):
            text = " ".join(ast.unparse(v) for a in call.args for v in [a, *self.index.values(a)])
            return MAC.search(text) is not None
        return name.endswith(".verify") and isinstance(call.func, ast.Attribute) and any(
            isinstance(v, ast.Call) and "HMAC" in self.qualname(v.func)
            for v in self.index.values(call.func.value))

    def _answer(self, node: ast.AST, kind: type[ast.AST]) -> str:
        """What the function answers when this step fails: the handler's, or the `if` body's."""
        child = node
        for above in self._above(node):
            if isinstance(above, _Function):
                break
            if isinstance(above, kind):
                if isinstance(above, ast.Try) and child in above.body:
                    body = [s for h in above.handlers for s in h.body]
                elif isinstance(above, ast.If) and child is above.test:
                    body = above.body if isinstance(above.test, ast.UnaryOp) else above.orelse
                else:
                    child = above
                    continue
                ends = [s for s in body if isinstance(s, (ast.Return, ast.Raise))]
                return ast.unparse(ends[0]) if ends and not (
                    isinstance(ends[0], ast.Raise) and ends[0].exc is None) else ""
            child = above
        return ""

    # ------------------------------------------------------------------ the peer's public value
    def _diffie_hellman(self) -> Iterator[Found]:
        """pow(g, x, p) and pow(peer, x, p) with nothing that compares `peer`: 0, 1 or p-1, or an
        element of a small subgroup, fixes the shared secret (NIST SP 800-56A, 5.6.2.3)."""
        powers: dict[tuple[ast.AST, str, str], list[ast.Call]] = {}
        for call in self.calls:
            if len(call.args) == 3 and self.qualname(call.func) == "pow":
                home = self.index.scope(call)
                owner = self.index.scope(home) if isinstance(home, _Function) else home
                key = owner if isinstance(owner, ast.ClassDef) else home
                powers.setdefault((key, ast.unparse(call.args[1]), ast.unparse(call.args[2])),
                                  []).append(call)
        for group in powers.values():
            if not any(self._word(c.args[0]) & {"g", "generator"} for c in group):
                continue
            for call in group:
                peer, home = call.args[0], self.index.scope(call)
                if isinstance(peer, ast.Name) and isinstance(home, _Function) \
                        and peer.id in _parameters(home) \
                        and (self._word(peer) & PEER or peer.id in ("A", "B", "Y")) \
                        and not self._judged(peer.id, home) and not self._multiplied(call, home):
                    yield "KN012", call, {"api": "pow(peer, x, p)",
                                          "reason_codes": ["DH_PUBLIC_VALUE_UNCHECKED"]}

    @staticmethod
    def _word(node: ast.expr) -> set[str]:
        name = node.id if isinstance(node, ast.Name) else node.attr if isinstance(
            node, ast.Attribute) else ""
        return _words(name)

    def _judged(self, name: str, home: ast.AST) -> bool:
        return any(isinstance(n, ast.Name) and n.id == name for node in ast.walk(home)
                   if isinstance(node, ast.Compare) or isinstance(node, ast.Call) and CHECKS.search(
                       self.qualname(node.func)) for n in ast.walk(node))

    def _multiplied(self, call: ast.Call, home: ast.AST) -> bool:
        """m * y^k is ElGamal encryption to a public key, not a handshake with a peer."""
        above = self.index.parent.get(call)
        names = {t.id for t in above.targets if isinstance(t, ast.Name)} if isinstance(
            above, ast.Assign) else set()
        return any(isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mult) and any(
            m is call or isinstance(m, ast.Name) and m.id in names for m in ast.walk(n))
            for n in ast.walk(home))
