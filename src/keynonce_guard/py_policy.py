"""Algorithm and parameter checks for Python: broken ciphers and hashes, ECB, weak key derivation,
short asymmetric keys, unverified tokens, and non-cryptographic randomness in security values.

The checks need concrete values ("md5", 1024, MODE_ECB) rather than the provenance the main
analyzer tracks, so `ValueIndex` resolves names, fields, parameters and return values of one file to
the expressions they may hold. Nothing is imported or run, and values are not copied to evidence.
"""

from __future__ import annotations

import ast
import re
from collections import defaultdict
from collections.abc import Callable, Iterator
from contextlib import contextmanager

MIN_ITERATIONS = 1000  # SP 800-132; the recommendation text asks for far more
MAX_VALUES = 12
MAX_DEPTH = 8
MAX_NAMES = 64
MAX_STEPS = 4000  # per question; helpers that call each other would otherwise grow exponentially

Report = Callable[..., None]
_Function = ast.FunctionDef | ast.AsyncFunctionDef
_BRANCH = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith, ast.Match)


class ValueIndex:
    """What the names of one file may hold at a given place. An unknown value is simply absent."""

    def __init__(self, tree: ast.Module) -> None:
        self.parent: dict[ast.AST, ast.AST] = {}
        self.assigned: dict[tuple[ast.AST, str], list[tuple[int, bool, ast.expr | None]]] = \
            defaultdict(list)
        self.fields: dict[str, list[ast.expr]] = defaultdict(list)
        self.functions: dict[str, list[_Function]] = defaultdict(list)
        self.classes: dict[str, ast.ClassDef] = {}
        self.calls: dict[str, list[ast.Call]] = defaultdict(list)
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parent[child] = node
        self.tree = tree
        self._scopes: dict[ast.AST, ast.AST] = {}
        self._steps = 0
        self._entered: list[tuple[ast.AST, ast.Call]] = []  # functions being evaluated, by call
        for node in ast.walk(tree):
            if isinstance(node, _Function):
                self.functions[node.name].append(node)
            elif isinstance(node, ast.ClassDef):
                self.classes[node.name] = node
            elif isinstance(node, ast.Call):
                name = node.func.attr if isinstance(node.func, ast.Attribute) else (
                    node.func.id if isinstance(node.func, ast.Name) else "")
                self.calls[name].append(node)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    self._bind(target, node.value, node)
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                self._bind(node.target, node.value, node)
            elif isinstance(node, (ast.AugAssign, ast.For, ast.AsyncFor)):
                self._bind(node.target, None, node)
            elif isinstance(node, ast.NamedExpr):
                self._bind(node.target, node.value, node)

    def scope(self, node: ast.AST) -> ast.AST:
        """The function, class or module whose body holds the node."""
        start = node
        if start not in self._scopes:
            while node in self.parent:
                node = self.parent[node]
                if isinstance(node, (*_Function.__args__, ast.ClassDef, ast.Module)):
                    break
            self._scopes[start] = node
        return self._scopes[start]

    def _bind(self, target: ast.expr, value: ast.expr | None, stmt: ast.AST) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            same = (isinstance(value, (ast.Tuple, ast.List))
                    and len(value.elts) == len(target.elts))
            for i, item in enumerate(target.elts):
                self._bind(item, value.elts[i] if same else None, stmt)
        elif isinstance(target, ast.Attribute):
            if value is not None:
                self.fields[target.attr].append(value)
        elif isinstance(target, ast.Name):
            home = self.scope(stmt)
            if isinstance(home, ast.ClassDef) and value is not None:
                self.fields[target.id].append(value)
            branch, node = False, stmt
            while node in self.parent and self.parent[node] is not home:
                node = self.parent[node]
                branch = branch or isinstance(node, _BRANCH)
            self.assigned[home, target.id].append((stmt.lineno, branch, value))

    def values(self, node: ast.expr | None, depth: int = 0) -> list[ast.expr]:
        if depth == 0:
            self._steps = 0
        self._steps += 1
        if node is None or depth > MAX_DEPTH or self._steps > MAX_STEPS:
            return []
        found: list[ast.expr] = []
        if isinstance(node, ast.Name):
            found = self._name(node, depth)
        elif isinstance(node, ast.Attribute):
            for value in self.fields.get(node.attr, []) if self._own_object(node.value) else []:
                found += self.values(value, depth + 1)
        elif isinstance(node, ast.IfExp):
            found = self.values(node.body, depth + 1) + self.values(node.orelse, depth + 1)
        elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
            for box in self.values(node.value, depth + 1):
                found += self.values(_item(box, node.slice.value), depth + 1)
        elif isinstance(node, ast.BinOp):
            sides = [self.values(s, depth + 1) for s in (node.left, node.right)]
            if all(len(s) == 1 and isinstance(s[0], ast.Constant)
                   and type(s[0].value) is int for s in sides):
                left, right = (s[0].value for s in sides)
                result = {ast.Mult: left * right, ast.Add: left + right, ast.Sub: left - right,
                          ast.Pow: left ** right if 0 <= right <= 16 and abs(left) < 100 else None,
                          ast.FloorDiv: left // right if right else None}.get(type(node.op))
                if result is not None:
                    return [ast.copy_location(ast.Constant(result), node)]
        elif isinstance(node, ast.Call):
            local = self._local(node)
            if local:
                for function in local:
                    self._entered.append((function, node))
                    for item in ast.walk(function):
                        if isinstance(item, ast.Return) and self.scope(item) is function:
                            found += self.values(item.value, depth + 1)
                    self._entered.pop()
                return found[:MAX_VALUES]
        return (found or [node])[:MAX_VALUES]

    def _local(self, node: ast.Call) -> list[_Function]:
        """The functions of this file that a call may run."""
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else (
            func.id if isinstance(func, ast.Name) else "")
        found = self.functions.get(name, [])
        known = isinstance(func, ast.Name) or (isinstance(func, ast.Attribute)
                                               and self._own_object(func.value))
        return found if known and len(found) <= 4 else []

    @contextmanager
    def entering(self, node: ast.expr) -> Iterator[None]:
        """While looking into what a call returned, its parameters are this call's arguments."""
        frames = [(f, node) for f in self._local(node)] if isinstance(node, ast.Call) else []
        self._entered += frames
        try:
            yield
        finally:
            del self._entered[len(self._entered) - len(frames):]

    def _own_object(self, node: ast.expr | None) -> bool:
        """`self`, `cls`, a class of this file or an instance of one."""
        if isinstance(node, ast.Call):
            node = node.func
            return isinstance(node, ast.Name) and node.id in self.classes
        if not isinstance(node, ast.Name):
            return False
        if node.id in ("self", "cls") or node.id in self.classes:
            return True
        return any(isinstance(v, ast.Call) and self._own_object(v)  # one step, no recursion
                   for home in (self.scope(node), self.tree)
                   for _, _, v in self.assigned.get((home, node.id), []))

    def _name(self, node: ast.Name, depth: int) -> list[ast.expr]:
        home = self.scope(node)
        inside = True
        while True:
            entries = self.assigned.get((home, node.id), [])
            if inside:
                entries = [e for e in entries if e[0] < node.lineno] or [
                    e for e in entries if e[0] == node.lineno]
            if entries:
                # keep the last unconditional assignment and every later conditional one
                entries = sorted(entries, key=lambda e: e[0])
                start = max((i for i, e in enumerate(entries) if not e[1]), default=0)
                out: list[ast.expr] = []
                for _, _, value in entries[start:]:
                    if value is not None and not (
                            isinstance(value, ast.Name) and value.id == node.id):
                        out += self.values(value, depth + 1)
                return out
            if isinstance(home, _Function) and node.id in _parameters(home):
                return self._argument(home, node.id, depth)
            if home is self.tree:
                return []
            home, inside = self.scope(home), False

    def _argument(self, function: _Function, name: str, depth: int) -> list[ast.expr]:
        params = _parameters(function)
        out: list[ast.expr] = []
        owner = self.scope(function)
        method = isinstance(owner, ast.ClassDef) and params[:1] in (["self"], ["cls"])
        calls = self.calls.get(function.name, [])
        if method and function.name == "__init__":
            calls = self.calls.get(owner.name, [])
        elif not isinstance(owner, ast.ClassDef):  # `text.encode("utf-8")` is not our `encode()`
            calls = [c for c in calls if isinstance(c.func, ast.Name)]
        entered = next((c for f, c in reversed(self._entered) if f is function), None)
        for call in [entered] if entered else calls:
            position = params.index(name) - bool(method)
            value = next((k.value for k in call.keywords if k.arg == name), None)
            if value is None and 0 <= position < len(call.args) and not any(
                    isinstance(a, ast.Starred) for a in call.args):
                value = call.args[position]
            if value is None:
                value = _default(function, name)
            out += self.values(value, depth + 1)
            if len(out) >= MAX_VALUES:  # callers keep no more than this
                break
        return out or self.values(_default(function, name), depth + 1)


def _parameters(node: _Function) -> list[str]:
    return [a.arg for a in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)]


def _default(node: _Function, name: str) -> ast.expr | None:
    plain = [*node.args.posonlyargs, *node.args.args]
    pairs = [*zip(plain[len(plain) - len(node.args.defaults):], node.args.defaults, strict=True),
             *zip(node.args.kwonlyargs, node.args.kw_defaults, strict=True)]
    return next((value for arg, value in pairs if arg.arg == name), None)


def _item(box: ast.expr, key: object) -> ast.expr | None:
    if isinstance(box, ast.Dict):
        return next((v for k, v in zip(box.keys, box.values, strict=True)
                     if isinstance(k, ast.Constant) and k.value == key), None)
    if isinstance(box, (ast.List, ast.Tuple)) and isinstance(key, int) and -len(
            box.elts) <= key < len(box.elts):
        return box.elts[key]
    return None


BROKEN_CIPHERS = {"DES", "DES3", "ARC2", "ARC4", "Blowfish", "CAST", "TripleDES", "RC2", "IDEA",
                  "CAST5"}
SLOW_HASH = re.compile(r"(?:^|\.)(?:hashpw|kdf|pbkdf2_hmac|scrypt|hash_secret(?:_raw)?|argon2\w*)$",
                       re.IGNORECASE)
CRYPTO_CALL = re.compile(r"(?:^|\.)(?:new|update|digest|encrypt\w*|decrypt\w*|seal|sign|hmac\w*|"
                         r"sha\w*|md5|blake\w*|GCM|CTR|CBC|CFB|OFB|ChaCha20\w*|\w*hash\w*)$",
                         re.IGNORECASE)
BROKEN_HASHES = {"md2", "md4", "md5", "sha", "sha1", "sha-1"}
WEAK_CURVES = {"secp192r1", "sect163k1", "sect163r2", "p-192", "p192", "prime192v1", "nist p-192"}
SECRET_WORDS = {"token", "otp", "totp", "password", "passwd", "passwords", "pwd", "secret", "salt",
                "nonce", "iv", "csrf", "pin", "passcode", "apikey", "credential", "credentials"}
KEY_WORDS = {"api", "secret", "session", "encryption", "encrypt", "private", "aes", "signing",
             "crypto", "master", "auth", "access"}
_WORD = re.compile(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])")


def _words(name: str) -> set[str]:
    return {w.lower() for w in _WORD.findall(name)}


def _secret_name(name: str) -> bool:
    words = _words(name)
    return bool(words & SECRET_WORDS or ("key" in words and words & KEY_WORDS)
                or {"session", "id"} <= words)



def _confusable(algorithms: list) -> bool:
    """HMAC next to a public-key algorithm: the public key, which anyone has, becomes the HMAC
    secret when an attacker picks HS256 (algorithm confusion, CVE-2022-29217 and kin)."""
    names = {str(a).upper() for a in algorithms if isinstance(a, str)}
    return any(n.startswith("HS") for n in names) and any(n[:2] in ("RS", "ES", "PS", "ED") for n in names)

def _argument(call: ast.Call, position: int | None, *names: str) -> ast.expr | None:
    if position is not None and position < len(call.args) and not any(
            isinstance(a, ast.Starred) for a in call.args[:position + 1]):
        return call.args[position]
    return next((k.value for k in call.keywords if k.arg in names), None)


class PolicyChecks:
    def __init__(self, tree: ast.Module, qualname: Callable[[ast.AST], str]) -> None:
        self.index = ValueIndex(tree)
        self.qualname = qualname
        self._open: set[ast.expr] = set()
        self._known: dict[ast.expr, set[str]] = {}
        self._cuts = self._asked = 0
        self._loops: dict[ast.AST, bool] = {}

    def _names(self, node: ast.expr | None) -> set[str]:
        """Dotted names an expression may refer to, e.g. {'hashlib.md5'}."""
        if node is None:
            return set()
        if node in self._known:
            return self._known[node]
        if not self._open:
            self._asked = 0
        self._asked += 1
        if node in self._open or self._asked > MAX_STEPS:  # `x = x.next()` refers to itself
            self._cuts += 1
            return set()
        cuts = self._cuts
        self._open.add(node)
        try:
            # wrappers that forward to a same-named method build ever longer names; no real API
            # name is this long
            found = set(sorted(n for n in self._resolve_names(node) if len(n) <= 200)[:MAX_NAMES])
        finally:
            self._open.discard(node)
        if cuts == self._cuts or not self._open:  # complete, so valid for any later question
            self._known[node] = found
        return found

    def _resolve_names(self, node: ast.expr) -> set[str]:
        out: set[str] = set()
        for value in self.index.values(node):
            if isinstance(value, ast.Attribute):
                out |= {f"{base}.{value.attr}" for base in self._names(value.value)}
            elif isinstance(value, ast.Name):
                out.add(self.qualname(value))
            elif isinstance(value, ast.Call):
                name = self.qualname(value.func)
                if name == "getattr" and len(value.args) >= 2:
                    out |= {f"{base}.{attr}" for base in self._names(value.args[0])
                            for attr in self._constants(value.args[1])}
                else:
                    out |= {f"{n}()" for n in self._names(value.func)}
        return {n.replace("Cryptodome.", "Crypto.", 1) if n.startswith("Cryptodome.") else n
                for n in out}

    def _constants(self, node: ast.expr | None) -> list[object]:
        return [v.value for v in self.index.values(node) if isinstance(v, ast.Constant)]

    def _below(self, node: ast.expr | None, minimum: int) -> bool:
        return any(type(v) is int and v < minimum for v in self._constants(node))

    def constant_bytes(self, node: ast.expr | None) -> bool:
        """A non-empty literal, also through .encode(), bytes(n) and `literal * n`."""
        if node is None or node in self._open:
            return False
        self._open.add(node)
        try:
            values = self.index.values(node)
            with self.index.entering(node):
                return self._is_constant(values)
        finally:
            self._open.discard(node)

    def _is_constant(self, values: list[ast.expr]) -> bool:
        for value in values:
            if isinstance(value, ast.Constant) and isinstance(value.value, (str, bytes)):
                if value.value:
                    return True
            elif isinstance(value, ast.Call):
                func = value.func
                if (isinstance(func, ast.Attribute) and func.attr in ("encode", "fromhex")
                        and self.constant_bytes(func.value if func.attr == "encode" else
                                                 _argument(value, 0))):
                    return True
                if self.qualname(func) == "bytes" and value.args and (
                        any(c != "" for c in self._constants(value.args[0])) or self.constant_bytes(value.args[0])):
                    return True
            elif (isinstance(value, ast.BinOp) and isinstance(value.op, ast.Mult)
                  and self.constant_bytes(value.left)):
                return True
        return False

    def call(self, node: ast.Call, report: Report, check_key: Callable[[ast.expr | None, str], None]
             ) -> None:
        for api in sorted(self._names(node.func)):
            self._api(api, node, report, check_key)
        if isinstance(node.func, ast.Name) and node.func.id == "pow" and len(node.args) == 3:
            # modular exponentiation with an exponent decoded from fixed bytes: a DH or RSA private
            # value. Plain integer exponents such as 65537 are public and stay silent.
            for value in self.index.values(node.args[1]):
                if (isinstance(value, ast.Call) and self.qualname(value.func) == "int.from_bytes"
                        and self.constant_bytes(_argument(value, 0))):
                    report("KN001", node, {"api": "pow", "source_kind": "constant",
                                           "reason_codes": ["PRIVATE_EXPONENT_CONSTANT"]})

    def _api(self, api: str, node: ast.Call, report: Report,
             check_key: Callable[[ast.expr | None, str], None]) -> None:
        def flag(rule: str, reason: str) -> None:
            report(rule, node, {"api": api, "reason_codes": [reason]})
        parts = api.split(".")
        last = parts[-1]
        if api.startswith("Crypto.Cipher.") and last == "new":
            if parts[-2] in BROKEN_CIPHERS:
                flag("KN031", "BROKEN_CIPHER")
            mode = _argument(node, 1, "mode")
            if any(n.endswith(".MODE_ECB") for n in self._names(mode)) or (
                    mode is not None and 1 in self._constants(mode)):
                flag("KN013", "ECB_MODE")
            self._short_tag(_argument(node, None, "mac_len"), flag)
        elif api.startswith("cryptography.hazmat.") and last in BROKEN_CIPHERS:
            flag("KN031", "BROKEN_CIPHER")
        elif api.startswith("cryptography.hazmat.") and last == "Cipher":
            if any(n.endswith("modes.ECB()") for n in self._names(_argument(node, 1, "mode"))):
                flag("KN013", "ECB_MODE")
        elif api.startswith("hashlib."):
            self._hashlib(last, node, flag, check_key, api)
        elif api.startswith("Crypto.Hash.") and last == "new":
            if parts[-2].lower() in BROKEN_HASHES:
                flag("KN032", "BROKEN_HASH")
        elif api.startswith("cryptography.hazmat.") and last == "Hash":
            if any(n.split(".")[-1].rstrip("()").lower() in BROKEN_HASHES
                   for n in self._names(_argument(node, 0, "algorithm"))):
                flag("KN032", "BROKEN_HASH")
        elif api.startswith("cryptography.hazmat.") and last == "GCM":
            self._short_tag(_argument(node, 2, "min_tag_length"), flag)
        elif api.startswith("cryptography.hazmat.") and last == "PBKDF2HMAC":
            self._derivation(node, _argument(node, 2, "salt"), _argument(node, 3, "iterations"),
                             flag)
        elif api.startswith("cryptography.hazmat.") and last == "Scrypt":
            self._derivation(node, _argument(node, 0, "salt"), None, flag)
        elif api in ("Crypto.Protocol.KDF.PBKDF2", "Crypto.Protocol.KDF.scrypt"):
            self._derivation(node, _argument(node, 1, "salt"),
                             _argument(node, 3, "count") if last == "PBKDF2" else None, flag)
            check_key(_argument(node, 0, "password"), api)
        else:
            self._asymmetric(api, last, node, flag)
            self._token(api, node, flag, check_key)
            if api.startswith("aws_encryption_sdk.") and last == "WrappingKey":
                check_key(_argument(node, 1, "wrapping_key"), api)

    def _short_tag(self, size: ast.expr | None, flag: Callable[[str, str], None]) -> None:
        """A tag of 4 or 8 bytes is forged with probability 2^-32 or 2^-64."""
        sizes = [v for v in self._constants(size) if isinstance(v, int)]
        if sizes and all(0 < v < 12 for v in sizes):
            flag("KN005", "GCM_TAG_TOO_SHORT")

    def _hashlib(self, last: str, node: ast.Call, flag: Callable[[str, str], None],
                 check_key: Callable[[ast.expr | None, str], None], api: str) -> None:
        if last == "pbkdf2_hmac":
            self._derivation(node, _argument(node, 2, "salt"), _argument(node, 3, "iterations"),
                             flag)
            check_key(_argument(node, 1, "password"), api)
            return
        if last == "scrypt":
            self._derivation(node, _argument(node, None, "salt"), None, flag)
            return
        names = {last.lower()}
        data = _argument(node, 0, "data", "string")
        if last == "new":
            names = {str(v).lower() for v in self._constants(_argument(node, 0, "name"))}
            data = _argument(node, 1, "data")
        declared = _argument(node, None, "usedforsecurity")
        if names & BROKEN_HASHES and False not in self._constants(declared):
            flag("KN032", "BROKEN_HASH")
        fast = {"sha224", "sha256", "sha384", "sha512"} | BROKEN_HASHES
        if names & fast and data is not None and any(
                isinstance(n, (ast.Name, ast.Attribute)) and _words(
                    n.id if isinstance(n, ast.Name) else n.attr)
                & {"password", "passwd", "pwd", "pw", "passphrase"}
                and not (n.id if isinstance(n, ast.Name) else n.attr).endswith("_PADDING") for n in ast.walk(data)) \
                and not self._iterated(node) and not self._stretched(node):
            flag("KN033", "PASSWORD_FAST_HASH")

    def _iterated(self, node: ast.Call) -> bool:
        """The function goes on hashing in a loop: a password scheme such as sha512-crypt."""
        home = self.index.scope(node)
        if home not in self._loops:
            self._loops[home] = isinstance(home, _Function) and any(
                isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)
                and c.func.attr in ("digest", "update")
                for loop in ast.walk(home) if isinstance(loop, (ast.For, ast.While))
                for c in ast.walk(loop))
        return self._loops[home]

    def _stretched(self, node: ast.Call) -> bool:
        """The digest goes into a slow password hash in the same function, e.g. to get past
        bcrypt's 72-byte limit: `password = sha256(password); bcrypt.hashpw(password, salt)`."""
        home = self.index.scope(node)
        if not isinstance(home, _Function):
            return False
        if "key" in _words(home.name) and any(SLOW_HASH.search(name.replace("_", "."))
                                              for name in self.index.functions):
            return True  # `compute_key_composite` feeds the KDF that the same file defines
        statement = node
        while not isinstance(statement, (ast.stmt, *_Function.__args__)):
            statement = self.index.parent[statement]
        bound = {t.id for t in statement.targets if isinstance(t, ast.Name)} if isinstance(
            statement, ast.Assign) else set()
        return any(
            isinstance(c, ast.Call) and c is not node
            # a slow hash, or a MAC under another key: the digest itself is not kept
            and (SLOW_HASH.search(self.qualname(c.func)) or self.qualname(c.func) == "hmac.new")
            and any(x is node or (isinstance(x, ast.Name) and x.id in bound)
                    for a in c.args for x in ast.walk(a)) for c in ast.walk(home))

    def _derivation(self, node: ast.Call, salt: ast.expr | None, rounds: ast.expr | None,
                    flag: Callable[[str, str], None]) -> None:
        if salt is not None and self.constant_bytes(salt):
            flag("KN033", "SALT_CONSTANT")
        if rounds is not None and self._below(rounds, MIN_ITERATIONS):
            flag("KN033", "ITERATIONS_TOO_LOW")

    def _asymmetric(self, api: str, last: str, node: ast.Call,
                    flag: Callable[[str, str], None]) -> None:
        size: ast.expr | None = None
        if api in ("Crypto.PublicKey.RSA.generate", "Crypto.PublicKey.DSA.generate"):
            size = _argument(node, 0, "bits")
        elif api.startswith("cryptography.hazmat."):
            if api.endswith("rsa.generate_private_key"):
                size = _argument(node, 1, "key_size")
            elif api.endswith(("dsa.generate_private_key", "dsa.generate_parameters")):
                size = _argument(node, 0, "key_size")
            elif api.endswith("dh.generate_parameters"):
                size = _argument(node, 1, "key_size")
            elif api.endswith("ec.generate_private_key"):
                curves = self._names(_argument(node, 0, "curve"))
                if any(c.split(".")[-1].rstrip("()").lower() in WEAK_CURVES for c in curves):
                    flag("KN034", "KEY_TOO_SHORT")
        elif api == "Crypto.PublicKey.ECC.generate" and any(str(v).lower() in WEAK_CURVES
               for v in self._constants(_argument(node, None, "curve"))):
            flag("KN034", "KEY_TOO_SHORT")
        # `try: generate(512); SUPPORTED = True`: the result is dropped, a capability test
        dropped = self.index.parent.get(node)
        probe = (isinstance(dropped, ast.Expr)
                 and isinstance(self.index.parent.get(dropped), ast.Try))
        if size is not None and not probe and self._below(size, 2048):
            flag("KN034", "KEY_TOO_SHORT")

    def _token(self, api: str, node: ast.Call, flag: Callable[[str, str], None],
               check_key: Callable[[ast.expr | None, str], None]) -> None:
        if api in ("jwt.encode", "jwt.decode", "jose.jwt.encode", "jose.jwt.decode"):
            check_key(_argument(node, 1, "key"), api)
            unsigned = [*self._constants(_argument(node, 2, "algorithm", "algorithms"))]
            for box in self.index.values(_argument(node, 2, "algorithms")):
                if isinstance(box, (ast.List, ast.Tuple)):
                    unsigned += [c for e in box.elts for c in self._constants(e)]
            off = False in self._constants(_argument(node, None, "verify"))
            for box in self.index.values(_argument(node, None, "options")):
                off = off or False in self._constants(_item(box, "verify_signature"))
            off = off and not self._verified_before(node)
            if off or any(str(a).lower() == "none" for a in unsigned if a is not None):
                flag("KN035", "TOKEN_SIGNATURE_NOT_VERIFIED")
            elif api.endswith("decode") and _confusable(unsigned):
                flag("KN035", "TOKEN_ALGORITHM_CONFUSION")
        elif api in ("hmac.new", "hmac.digest"):
            key = _argument(node, 0, "key")
            # HKDF-Extract uses a string of zero bytes as its default salt, passed as the HMAC key
            if isinstance(key, ast.Attribute) or not any(
                    isinstance(v, ast.BinOp) for v in self.index.values(key)):
                check_key(key, api)

    def _verified_before(self, node: ast.Call) -> bool:
        """The same token went through a check with a key earlier in this function; decoding it
        again without the check only reads the claims."""
        token = ast.unparse(node.args[0]) if node.args else ""
        return bool(token) and any(
            isinstance(c, ast.Call) and c.lineno < node.lineno and c.args
            and ast.unparse(c.args[0]) == token
            and re.search(r"(?:^|\.)(?:decode|decode_complete|verify\w*)$", self.qualname(c.func))
            and _argument(c, 1, "key") is not None
            and not any(k.arg in ("options", "verify") for k in c.keywords)
            for c in ast.walk(self.index.scope(node)))

    def _public_random(self, node: ast.AST, names: list[str]) -> bool:
        """A protocol nonce that only has to differ (transaction, version message) and never meets
        a hash, MAC or cipher here, or the separator of a MIME message."""
        home = self.index.scope(node)
        if "boundary" in getattr(home, "name", ""):
            return True
        if any(_words(n) & (SECRET_WORDS - {"nonce"}) or "key" in _words(n) for n in names):
            return False
        if isinstance(node, ast.keyword):
            call = self.index.parent.get(node)
            return not (isinstance(call, ast.Call) and CRYPTO_CALL.search(self.qualname(call.func)))
        if not isinstance(node, ast.Assign):
            return False
        bound = {ast.unparse(t) for t in node.targets}
        area = home if all(isinstance(t, ast.Name) for t in node.targets) else self.index.tree
        return not any(
            isinstance(c, ast.Call) and CRYPTO_CALL.search(self.qualname(c.func))
            and any(isinstance(x, (ast.Name, ast.Attribute)) and ast.unparse(x) in bound
                    for a in (*c.args, *(k.value for k in c.keywords)) for x in ast.walk(a))
            for c in ast.walk(area))

    def weak_secrets(self) -> Iterator[tuple[ast.AST, str]]:
        """`token = random.choice(...)`: general-purpose randomness bound to a security name."""
        def parts(value: ast.AST) -> Iterator[ast.AST]:
            yield value
            for child in ast.iter_child_nodes(value):
                if isinstance(value, ast.Dict) and child in value.values:
                    key = value.keys[value.values.index(child)]
                    if isinstance(key, ast.Constant) and not _secret_name(str(key.value)):
                        continue  # {"device_id": random...} inside a call that returns the token
                yield from parts(child)

        def weak(value: ast.expr) -> str | None:
            for item in parts(value):
                if isinstance(item, ast.Call):
                    api = self.qualname(item.func)
                    if api.startswith(("random.", "numpy.random.")) and "SystemRandom" not in api \
                            and not api.endswith(".seed"):
                        return api
            return None
        for node in ast.walk(self.index.tree):
            names: list[str] = []
            value: ast.expr | None = None
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                names = [t.id if isinstance(t, ast.Name) else t.attr for t in targets
                         if isinstance(t, (ast.Name, ast.Attribute))]
            elif isinstance(node, ast.Return) and node.value is not None:
                home = self.index.scope(node)
                names, value = [getattr(home, "name", "")], node.value
            elif isinstance(node, ast.keyword) and node.arg:
                names, value = [node.arg], node.value
            if value is not None and any(_secret_name(n) for n in names):
                api = weak(value)
                if api and not self._public_random(node, names):
                    yield value, api
