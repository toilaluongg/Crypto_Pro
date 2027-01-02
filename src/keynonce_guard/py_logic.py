"""Mistakes in Python crypto code that only show when two statements are read together.

The value-following checks ask where one key or nonce comes from. These ask how it is used: the same
random nonce handed to two encryptions, a tag that is read past, an IV the attacker can predict, a
signature ephemeral made once and used for every message, a token that picks its own algorithm.

Each check needs both halves of the mistake in one function (or one class). Anything between them that
could change the value, or keep both from running, gives nothing. The code is parsed, never run.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator

from .py_policy import PolicyChecks, _argument, _Function, _parameters, _words

Found = tuple[str, ast.AST, dict[str, object]]
AEAD = ("AESGCM()", "ChaCha20Poly1305()", "AESCCM()", "AESOCB3()")  # not the misuse-resistant SIV
MODES = ("CTR()", "GCM()", "CBC()", "CFB()", "CFB8()", "OFB()")
RANDOM = re.compile(r"(?:^|\.)(?:urandom|token_bytes|get_random_bytes|randbytes|getrandbits|randbelow|"
                    r"randint|randrange|randfield|getRandomRange|getRandomInteger|getRandomNBitInteger)$")
PARSED_KEY = re.compile(r"\b(?:from_jwk|get_signing_key(?:_from_jwt)?|load_(?:pem|der)_public_key)\b")
INVERSE = re.compile(r"(?:^|[._])(?:inverse|invert|inv|modinv|mod_inverse|inverse_mod|mod_inv|modular_inverse)$",
                     re.IGNORECASE)
_LOOPS = (ast.For, ast.AsyncFor, ast.While)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_LEAVES = (ast.Return, ast.Raise, ast.Continue, ast.Break)


def _targets(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


class LogicChecks:
    def __init__(self, checks: PolicyChecks) -> None:
        self.checks, self.index, self.qualname = checks, checks.index, checks.qualname
        self.calls = [n for n in ast.walk(self.index.tree) if isinstance(n, ast.Call)]

    def find(self) -> Iterator[Found]:
        yield from self._nonces()
        yield from self._tags()
        yield from self._ivs()
        yield from self._ephemerals()
        yield from self._tokens()

    # ------------------------------------------------------------------ where two calls stand
    def _above(self, node: ast.AST) -> Iterator[ast.AST]:
        while node in self.index.parent:
            node = self.index.parent[node]
            yield node

    def _both_run(self, first: ast.AST, second: ast.AST) -> bool:
        """The second can follow the first in one call: not in the other arm of a branch, and the
        first does not end the function or the iteration."""
        over, below = {}, second
        for node in self._above(second):
            over[id(node)], below = below, node
        child = first
        for node in self._above(first):
            if id(node) in over:
                if not isinstance(node, (ast.If, ast.IfExp, ast.Try, ast.Match)):
                    return True
                one, other = self._arm(node, child), self._arm(node, over[id(node)])
                # a condition runs before either arm, a `try` body before its else and finally
                return one == other or one in ("test", "subject") \
                    or one == "body" and other in ("orelse", "finalbody") and isinstance(node, ast.Try)
            if isinstance(node, _LEAVES):
                return False
            for name in ("body", "orelse", "handlers", "finalbody"):
                block = getattr(node, name, None)
                if isinstance(block, list) and child in block and isinstance(block[-1], _LEAVES):
                    return False
            child = node
        return False

    @staticmethod
    def _arm(node: ast.AST, child: ast.AST) -> str:
        for name, value in ast.iter_fields(node):
            if value is child:
                return name
            if isinstance(value, list) and any(v is child for v in value):
                return name if name not in ("handlers", "cases") else f"{name}{value.index(child)}"
        return ""

    def _changed(self, names: set[str], home: ast.AST, after: int, until: int) -> bool:
        return any(after < line <= until for name in names
                   for line, _, _ in self.index.assigned.get((home, name), []))

    def _repeats(self, node: ast.AST, fixed: set[str]) -> bool:
        """A comprehension around the call that binds none of the names."""
        for above in self._above(node):
            if isinstance(above, (*_Function.__args__, ast.Lambda, ast.ClassDef)):
                return False
            if isinstance(above, _COMPREHENSIONS):
                bound = set().union(*(_targets(g.target) for g in above.generators))
                if node is not above.generators[0].iter and not bound & fixed:
                    return True
        return False

    # ------------------------------------------------------------------ one nonce, two messages
    def _one(self, node: ast.expr | None) -> ast.expr | None:
        found = self.index.values(node) if node is not None else []
        return found[0] if len(found) == 1 else None

    def _encryptions(self) -> Iterator[tuple[ast.Call, ast.expr, ast.expr, str]]:
        """(call, key, nonce, api) of every encryption whose key and nonce are written out."""
        used = {id(v) for c in self.calls if isinstance(c.func, ast.Attribute)
                and c.func.attr.startswith("encrypt") for v in self.index.values(c.func.value)}
        for call in self.calls:
            if isinstance(call.func, ast.Attribute) and call.func.attr == "encrypt":
                names = self.checks._names(call.func.value)
                made = self._one(call.func.value)
                nonce = _argument(call, 0, "nonce")
                if not any(n.endswith(AEAD) for n in names):
                    # `self._keys[ref].encrypt(nonce, data, aad)`: the AEAD call shape, class unknown
                    if len(call.args) == 3 and isinstance(nonce, ast.Name) and self._random(nonce) \
                            and "siv" not in ast.unparse(call.func).lower() + " ".join(names).lower():
                        yield call, call.func.value, nonce, "encrypt(nonce, data, aad)"
                    continue
                if names and nonce is not None and all(n.endswith(AEAD) for n in names) \
                        and isinstance(made, ast.Call):
                    key = _argument(made, 0, "key")
                    if key is not None:
                        yield call, key, nonce, min(names).removesuffix("()")
            elif isinstance(call.func, ast.Attribute) and call.func.attr == "encryptor":
                made = self._one(call.func.value)
                if isinstance(made, ast.Call) and self.qualname(made.func).endswith("Cipher"):
                    algorithm = self._one(_argument(made, 0, "algorithm"))
                    mode = self._one(_argument(made, 1, "mode"))
                    if not isinstance(algorithm, ast.Call):
                        continue
                    key = _argument(algorithm, 0, "key")
                    api = self.qualname(algorithm.func)
                    nonce = None
                    if api.endswith("ChaCha20"):
                        nonce = _argument(algorithm, 1, "nonce")
                    elif isinstance(mode, ast.Call) and f"{self.qualname(mode.func)}()".endswith(MODES):
                        nonce, api = _argument(mode, 0, "nonce", "initialization_vector"), \
                            self.qualname(mode.func)
                    if key is not None and nonce is not None:
                        yield call, key, nonce, api
            elif id(call) in used:
                api = next((n for n in self.checks._names(call.func)
                            if n.startswith("Crypto.Cipher.") and n.endswith(".new")), "")
                modes = self.checks._names(_argument(call, 1, "mode"))
                key = _argument(call, 0, "key")
                nonce = _argument(call, None, "nonce", "iv", "IV") or (
                    _argument(call, 2) if not any(n.endswith("MODE_SIV") for n in modes) else None)
                if api and key is not None and nonce is not None and not any(
                        n.endswith(("MODE_SIV", "MODE_ECB")) for n in modes):
                    yield call, key, nonce, api

    def _nonces(self) -> Iterator[Found]:
        sites: dict[tuple[ast.AST, str, str], list[tuple[ast.Call, str]]] = {}
        for call, key, nonce, api in self._encryptions():
            home = self.index.scope(call)
            if self.checks.constant_bytes(nonce):
                continue  # a constant is KN003 already
            fixed = {n.id for part in (key, nonce) for n in ast.walk(part) if isinstance(n, ast.Name)}
            if isinstance(nonce, ast.Name):
                if self._repeats(call, fixed):
                    yield "KN004", call, self._reuse(api, "NONCE_REUSED_FOR_EVERY_ITEM")
                    continue
                if self._made_once(nonce, home):
                    yield "KN004", call, self._reuse(api, "NONCE_FIXED_PER_PROCESS")
                    continue
                sites.setdefault((home, ast.unparse(key), nonce.id), []).append((call, api))
            elif isinstance(nonce, ast.Attribute) and self._set_in_init(nonce, home):
                yield "KN004", call, self._reuse(api, "NONCE_FIXED_PER_OBJECT")
        for (home, key, nonce), group in sites.items():
            group.sort(key=lambda s: (s[0].lineno, s[0].col_offset))
            names = {nonce, key.split(".")[0].split("[")[0]}
            for i, (second, api) in enumerate(group):
                if any(self._both_run(first, second)
                       and not self._changed(names, home, first.lineno, second.lineno)
                       for first, _ in group[:i]):
                    yield "KN004", second, self._reuse(api, "NONCE_REUSED_IN_FUNCTION")

    @staticmethod
    def _reuse(api: str, reason: str) -> dict[str, object]:
        return {"api": api, "reason_codes": [reason]}

    def _random(self, node: ast.expr | None) -> bool:
        return any(isinstance(c, ast.Call) and RANDOM.search(self.qualname(c.func))
                   for v in self.index.values(node) for c in ast.walk(v))

    def _made_once(self, name: ast.Name, home: ast.AST) -> bool:
        """`NONCE = os.urandom(12)` at the top of the module, used inside a function."""
        if not isinstance(home, _Function) or name.id in _parameters(home) \
                or (home, name.id) in self.index.assigned:
            return False
        made = self.index.assigned.get((self.index.tree, name.id), [])
        rewritten = any(isinstance(g, ast.Global) and name.id in g.names
                        for g in ast.walk(self.index.tree))
        return len(made) == 1 and not rewritten and self._random(made[0][2])

    def _set_in_init(self, nonce: ast.Attribute, home: ast.AST) -> bool:
        """`self.nonce = os.urandom(12)` in __init__ and nowhere else, used by another method."""
        owner = self.index.scope(home) if isinstance(home, _Function) else None
        if not isinstance(owner, ast.ClassDef) or home.name.startswith("__") or not (
                isinstance(nonce.value, ast.Name) and nonce.value.id == "self"):
            return False
        writes = [(self.index.scope(n), n) for n in ast.walk(owner)
                  if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign))
                  for t in (n.targets if isinstance(n, ast.Assign) else [n.target])
                  for a in ast.walk(t) if isinstance(a, ast.Attribute) and a.attr == nonce.attr]
        return len(writes) == 1 and getattr(writes[0][0], "name", "") == "__init__" and isinstance(
            writes[0][1], ast.Assign) and self._random(writes[0][1].value)

    # ------------------------------------------------------------------ the tag is never checked
    def _tags(self) -> Iterator[Found]:
        for node in ast.walk(self.index.tree):
            if isinstance(node, ast.Try):
                yield from self._returned_unverified(node)
        for call in self.calls:
            func = call.func
            if not isinstance(func, ast.Attribute):
                continue
            if func.attr == "decrypt" and isinstance(func.value, ast.Call):
                # AES.new(key, AES.MODE_GCM, nonce=n).decrypt(ct): nothing is left to verify with
                made = self.checks._names(func.value.func)
                modes = self.checks._names(_argument(func.value, 1, "mode"))
                if any(n.endswith(("MODE_GCM", "MODE_CCM", "MODE_EAX", "MODE_OCB")) for n in modes) \
                        and any(n.startswith("Crypto.Cipher.AES.new") for n in made) \
                        or "Crypto.Cipher.ChaCha20_Poly1305.new" in made:
                    yield "KN005", call, {"api": min(made),
                                          "reason_codes": ["DECRYPT_WITHOUT_VERIFY"]}
            elif func.attr == "decryptor" and self._gcm(func.value) and self._unfinished(call) \
                    and not self._dropped(call):
                yield "KN005", call, {"api": "Cipher.decryptor",
                                      "reason_codes": ["DECRYPT_WITHOUT_FINALIZE"]}

    def _returned_unverified(self, node: ast.Try) -> Iterator[Found]:
        """`except InvalidTag: return ciphertext`: the caller gets the bytes that failed the check."""
        data: set[str] = set()
        for statement in node.body:
            for call in ast.walk(statement):
                if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) \
                        and call.func.attr in ("decrypt", "decrypt_and_verify"):
                    at = 1 if any(n.endswith(AEAD) for n in self.checks._names(call.func.value)) else 0
                    given = _argument(call, at, "data", "ciphertext")
                    if isinstance(given, ast.Name):
                        data.add(given.id)
        for handler in node.handlers:
            if handler.type is None or not self.qualname(handler.type).endswith("InvalidTag"):
                continue
            for item in ast.walk(handler):
                if isinstance(item, ast.Return) and isinstance(item.value, ast.Name) \
                        and item.value.id in data:
                    yield "KN005", item, {"exception": "InvalidTag",
                                          "reason_codes": ["UNVERIFIED_DATA_RETURNED"]}

    def _gcm(self, node: ast.expr) -> bool:
        made = self._one(node)
        return isinstance(made, ast.Call) and self.qualname(made.func).endswith("Cipher") and any(
            n.endswith("modes.GCM()") for n in self.checks._names(_argument(made, 1, "mode")))

    def _dropped(self, call: ast.Call) -> bool:
        """Every caller in the file throws the plaintext away: trying keys on one message."""
        home = self.index.scope(call)
        callers = self.index.calls.get(home.name, []) if isinstance(home, _Function) else []
        return bool(callers) and all(isinstance(self.index.parent.get(c), ast.Expr) for c in callers)

    def _unfinished(self, call: ast.Call) -> bool:
        """The decryptor is read with update() and dropped, in a function that never finalizes."""
        above = self.index.parent.get(call)
        if isinstance(above, ast.Attribute):
            return above.attr == "update"  # Cipher(...).decryptor().update(ct)
        home = self.index.scope(call)
        target = above.targets[0] if isinstance(above, ast.Assign) and len(above.targets) == 1 \
            else above.target if isinstance(above, ast.AnnAssign) else None
        if not isinstance(target, ast.Name):
            return False
        name, updated = target.id, False
        for item in ast.walk(home):
            if isinstance(item, ast.Name) and item.id == name and isinstance(item.ctx, ast.Load):
                use = self.index.parent.get(item)
                if not isinstance(use, ast.Attribute) or use.attr.startswith("finalize"):
                    return False  # finalized, or handed to someone who may do it
                updated = updated or use.attr.startswith("update")
        return updated

    # ------------------------------------------------------------------ CBC with a predictable IV
    def _ivs(self) -> Iterator[Found]:
        for call, key, iv, api in self._encryptions():
            if not (api.endswith("modes.CBC") or any(
                    n.endswith("MODE_CBC") for n in self.checks._names(_argument(call, 1, "mode")))):
                continue
            if self._same_as_key(key, iv):
                yield "KN003", call, {"api": api, "reason_codes": ["IV_TAKEN_FROM_KEY"]}
            elif self._chained(iv, self.index.scope(call)):
                yield "KN008", call, {"api": api, "reason_codes": ["IV_IS_PREVIOUS_CIPHERTEXT"]}
            elif self._counted(iv):
                yield "KN008", call, {"api": api, "reason_codes": ["IV_FROM_COUNTER"]}

    def _same_as_key(self, key: ast.expr, iv: ast.expr) -> bool:
        def base(node: ast.expr) -> ast.expr:
            while isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
                node = node.value
            return node
        if not isinstance(key, (ast.Name, ast.Attribute)):
            return False
        candidates = [iv, *self.index.values(iv)]
        # the whole key is the key here; `data[:32]` and `data[32:]` are two parts of a longer secret
        return any(ast.unparse(base(c)) == ast.unparse(key) for c in candidates)

    def _chained(self, iv: ast.expr, home: ast.AST) -> bool:
        """`self.last = ct[-16:]` in the function that uses self.last as its IV (TLS 1.0, BEAST)."""
        return isinstance(iv, ast.Attribute) and isinstance(home, _Function) and any(
            isinstance(n, ast.Assign) and any(ast.unparse(t) == ast.unparse(iv) for t in n.targets)
            and isinstance(n.value, ast.Subscript) and isinstance(n.value.slice, ast.Slice)
            and n.value.slice.upper is None and isinstance(n.value.slice.lower, ast.UnaryOp)
            for n in ast.walk(home))

    def _counted(self, iv: ast.expr) -> bool:
        """A number turned into sixteen bytes. The number may itself be random: that is no counter."""
        for value in self.index.values(iv):
            if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) \
                    and value.func.attr == "to_bytes":
                number = value.func.value
            elif isinstance(value, ast.Call) and self.qualname(value.func) == "struct.pack" \
                    and len(value.args) >= 2:
                number = value.args[-1]
            else:
                return False
            if not isinstance(number, (ast.Name, ast.Attribute)):
                return False
            words = _words(number.id if isinstance(number, ast.Name) else number.attr)
            if not words & {"counter", "ctr", "count", "seq", "sequence", "index", "sector", "i",
                            "n", "seqno", "seqnum", "num", "number", "block"} or any(
                    isinstance(c, ast.Call) for v in self.index.values(number) for c in ast.walk(v)):
                return False
        return bool(self.index.values(iv))

    # ------------------------------------------------------------------ signature and ElGamal k
    def _ephemerals(self) -> Iterator[Found]:
        for node in ast.walk(self.index.tree):
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
                for one, other in ((node.left, node.right), (node.right, node.left)):
                    k = self._inverted(one)
                    if k is not None and self._sum_with_product(other) and self._kept(k, node):
                        yield "KN007", node, {"api": "s = k^-1 (z + r d)",
                                              "reason_codes": ["SIGNATURE_K_REUSED"]}
                        break
                    k = self._exponent(one)
                    if k is not None and self._kept(k, node, message=other) and self._random(k):
                        yield "KN004", node, {"api": "m * y^k",
                                              "reason_codes": ["ELGAMAL_EPHEMERAL_REUSED"]}
                        break

    def _resolved(self, node: ast.expr) -> list[ast.expr]:
        while isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            node = node.left
        return self.index.values(node)

    def _inverted(self, node: ast.expr) -> ast.Name | None:
        """k of pow(k, -1, n) or inverse(k, n), also through one name (`kinv`)."""
        for value in self._resolved(node):
            if isinstance(value, ast.Call) and value.args and isinstance(value.args[0], ast.Name):
                name = self.qualname(value.func)
                power = name == "pow" and len(value.args) == 3 and ast.unparse(
                    value.args[1]) == "-1"
                if power or INVERSE.search(name):
                    return value.args[0]
        return None

    def _sum_with_product(self, node: ast.expr) -> bool:
        while isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            node = node.left
        return isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub)) and any(
            isinstance(part, ast.BinOp) and isinstance(part.op, ast.Mult)
            for side in (node.left, node.right) for part in self._resolved(side))

    def _exponent(self, node: ast.expr) -> ast.Name | None:
        for value in self._resolved(node):
            if isinstance(value, ast.Call) and self.qualname(value.func) == "pow" \
                    and len(value.args) == 3 and isinstance(value.args[1], ast.Name):
                return value.args[1]
        return None

    def _kept(self, k: ast.Name, node: ast.AST, message: ast.expr | None = None) -> bool:
        """One k serves several messages: it is made at the top of the module and used in a function,
        or made before the loop that signs or encrypts."""
        home = self.index.scope(node)
        if message is None and self._made_once(k, home):
            return True
        around: set[int] = set()
        for above in self._above(node):
            if isinstance(above, (*_Function.__args__, ast.Lambda, ast.Module)):
                break
            around.add(id(above))
            if isinstance(above, _COMPREHENSIONS):
                bound = set().union(*(_targets(g.target) for g in above.generators))
            elif isinstance(above, (ast.For, ast.AsyncFor)):
                # `for k in range(...)`, or `k = randbelow(n)` anywhere in the loop: a new one each time
                bound = _targets(above.target) | {n.id for n in ast.walk(above) if isinstance(
                    n, ast.Name) and isinstance(n.ctx, ast.Store)}
            else:
                continue
            used = _targets(message) if message is not None else _targets(node)
            return k.id not in bound and bool(bound & used) and (home, k.id) in self.index.assigned \
                and self._random(k)
        return False

    # ------------------------------------------------------------------ a token that names its check
    def _tokens(self) -> Iterator[Found]:
        for call in self.calls:
            api = self.qualname(call.func)
            if api not in ("jwt.decode", "jose.jwt.decode", "jose.jws.verify", "joserfc.jwt.decode"):
                continue
            given = _argument(call, None, "algorithms") or _argument(call, 2)
            if given is None:
                continue
            parts = [e for box in self.index.values(given) for e in (
                box.elts if isinstance(box, (ast.List, ast.Tuple, ast.Set)) else [box])]
            home = self.index.scope(call)
            while not isinstance(outer := self.index.scope(home), (ast.Module, ast.ClassDef)) \
                    and outer is not home:
                home = outer  # a helper inside the function that made the checks
            key = _argument(call, 1, "key")
            # PyJWT refuses a parsed public key for HMAC and for `none`; joserfc takes `none`
            typed = api == "jwt.decode" and any(PARSED_KEY.search(ast.unparse(v))
                                                for v in self.index.values(key))
            if any(self._from_token(p) for p in parts) and not typed and not self._allowed(parts, home):
                yield "KN035", call, {"api": api, "reason_codes": ["TOKEN_ALGORITHM_FROM_TOKEN"]}

    def _from_token(self, node: ast.expr, depth: int = 0) -> bool:
        """The `alg` field of a header read without a check. Another field, such as `iss`, may pick
        an issuer from the program's own list, whose algorithms are then its own."""
        for value in [node, *self.index.values(node)]:
            for item in ast.walk(value):
                if isinstance(item, ast.Subscript) and isinstance(item.slice, ast.Constant):
                    box, field = item.value, item.slice.value
                elif isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute) \
                        and item.func.attr == "get" and item.args \
                        and isinstance(item.args[0], ast.Constant):
                    box, field = item.func.value, item.args[0].value
                else:
                    if depth < 3 and isinstance(item, ast.Name) and item is not node \
                            and self._from_token(item, depth + 1):
                        return True
                    continue
                if field == "alg" and any(self._unchecked_header(v) for v in self.index.values(box)):
                    return True
        return False

    def _unchecked_header(self, node: ast.expr) -> bool:
        """`get_unverified_header(token)`, or joserfc's `extract_compact(token).headers()`."""
        if isinstance(node, ast.Call) and self.qualname(node.func).endswith(
                ("get_unverified_header", "get_unverified_headers")):
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr == "headers":
            return any(isinstance(v, ast.Call) and self.qualname(v.func).endswith("extract_compact")
                       for v in [node.func.value, *self.index.values(node.func.value)])
        return False

    def _allowed(self, parts: list[ast.expr], home: ast.AST) -> bool:
        """The function compares the algorithm with a list or a value first. Turning one bad value
        away (`if alg == "HS256": raise`) still lets the token choose among all the others."""
        names = {ast.unparse(p) for p in parts}
        for node in ast.walk(home):
            if not isinstance(node, ast.Compare) or isinstance(node.ops[0], (ast.Is, ast.IsNot)):
                continue
            above = self.index.parent.get(node)
            if isinstance(node.ops[0], ast.Eq) and isinstance(above, ast.If) and above.test is node \
                    and isinstance(above.body[-1], ast.Raise):
                continue
            sides = {ast.unparse(x) for x in (node.left, *node.comparators)}
            if sides & names or any("alg" in x.lower() for x in sides):
                return True
        return False
