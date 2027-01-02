"""What the code around a source finding does, so that a finding can be judged by what an attacker
gains and not by the pattern alone. Read from the syntax tree; nothing is imported or run.

`code`      where the code lives: product, test, example, tooling, vendored
`does`      encrypt, decrypt, sign, verify (the function around the finding, else its class)
`key`       for a nonce: fixed, held (kept between calls), fresh (made in this call), given
`mode`      the block mode or AEAD named in the statement
`value`     for a module-level key: literal, environment_default, runtime
`debug`     the settings file switches debugging on
`input`     fixed when the function only encrypts constants (a key check value)
`result`    key when what comes out is itself used as a key
`reader`    elsewhere when no file of the scan decrypts anything (set by the scan service)
`used`      a module-level secret signs here (token), belongs to a settings file, or neither
`stated`    unused when the value itself says that nothing depends on it, refused when the constant
            only stands in for a missing key and the result is thrown away, no_session when no code
            of the web application signs a session
`keyspace_bits`  how many values a weak random draw can take, when the code states it
"""

from __future__ import annotations

import ast
import math
import re
from pathlib import PurePosixPath
from typing import Any

from .models import Finding

Scope = ast.FunctionDef | ast.AsyncFunctionDef

VENDORED = re.compile(r"(?:^|/)(?:site-packages|dist-packages|node_modules|\.?[^/]*venv[^/]*)/|"
                      r"(?:^|/)lib/(?:forge-std|openzeppelin-contracts[^/]*|solmate|solady|ds-test)/",
                      re.IGNORECASE)  # Foundry keeps dependencies as submodules under lib/
TEST = re.compile(r"(?:^|/)(?:tests?|testing|t|testapp|testproject|test_project|runtests|fixtures|"
                  r"test_vectors|src/test|[^/]*_tests?|tests?_[^/]*|(?:[^/]*[_-])?(?:mock|fake)[^/]*)/|(?:^|/)(?:test_[^/]*|[^/]*_tests?|conftest|tests?|mock|"
                  r"testsettings|test_?settings|[^/]*_test_vectors)\.py$|Tests?\.java$|"
                  r"(?:^|[/.])(?:tests?|spec)\.[cm]?[jt]sx?$",
                  re.IGNORECASE)
EXAMPLE = re.compile(r"(?:^|/)(?:(?:[^/]*[_-])?examples?|samples?|demos?|docs?(?:_src)?|tutorials?|sandbox|"
                     r"example_?project|bench(?:es|marks?)?|practicals?|exercises?|lessons?|homeworks?|"
                     r"assignments?|challenges?|playground)/|"
                     r"(?:^|/)(?:[^/]*_)?(?:example|demo|sample|benchmark|perf)s?\.(?:py|java)$|"
                     r"(?-i:[a-z0-9](?:Demo|Example|Sample)s?\.java$)", re.IGNORECASE)
TOOLING = re.compile(r"(?:^|/)(?:scripts?|tools?|bin|dev|\.github|ci)/", re.IGNORECASE)

ENCRYPTS = re.compile(r"^(?:[a-z0-9_]*_)?(?:encrypt|encryptor|encipher|seal|secretbox|box_afternm)"
                      r"(?:_.*)?$|^(?:encrypt|seal)[A-Z_].*$|^[a-z]+(?:Encrypt|Seal)$")
DECRYPTS = re.compile(r"^(?:[a-z0-9_]*_)?(?:decrypt|decryptor|decipher|unseal|unwrap|box_open)"
                      r"(?:_.*)?$|^(?:decrypt|unseal|unwrap)[A-Z_].*$|^[a-z]+(?:Decrypt|Unseal)$")
NAMED_MODE = re.compile(r"MODE_(CTR|GCM|CFB|OFB|EAX|CCM|OCB|SIV|CBC|OPENPGP)|"
                        r"modes\.(CTR|GCM|CFB|OFB|CBC)")
MODES = re.compile(r"(AESGCM|AESCCM|ChaCha20|Salsa20|secretbox|\bBox\b|box_afternm)"
                   r"|_(ctr|gcm|cbc|cfb|ccm)(?:_|\b)|(chacha20)")
FRESH = re.compile(r"(?:urandom|token_bytes|get_random_bytes|randbytes|random|generate_key|"
                   r"generate_private_key|new_key|bit_length|exchange)$", re.IGNORECASE)
DERIVES = re.compile(r"(?:derive\w*|\w*hkdf\w*|\w*pbkdf2\w*|scrypt|\w*kdf)$", re.IGNORECASE)
COMPARES = {"compare_digest", "constant_time_compare", "verify", "constant_time_equals"}
CIPHERS = re.compile(r"(?:^|\.)(?:AES|AESGCM|AESCCM|ChaCha20\w*|Salsa20|DES3?|TripleDES|Blowfish|"
                     r"ARC4|Fernet|SecretBox|Camellia|SM4)(?:\.new)?$")


TEST_SCOPE = re.compile(r"^_*(?:test(?:_|$)|self_?test|Test)|TestVector|test_vectors?$|"
                        r"known_?answer|SelfTest|(?:^|_)kat(?:_|$)", re.ASCII)
DEMO_SCOPE = re.compile(r"(?:^|_)(?:demo|example|vulnerable|insecure)(?:_|$)|^_*(?:demo|example)",
                        re.IGNORECASE)
PLACEHOLDER = re.compile(r"^\s*(?:\{\{.*\}\}|\$?\{\w+\}|<[\w -]+>|%%\w+%%|__\w+__|%\(?\w+\)?s|\{%.*%\})\s*$")
DEMO_FILE = re.compile(r"^#+\s*(?:(?:an?|this is an?|simple|minimal|basic|usage)\s+){0,2}"
                       r"(?:examples?|demo|sample|benchmark)\b", re.IGNORECASE | re.MULTILINE)
DEMO_DOC = re.compile(r"^\s*(?:[\w-]+\s+){0,2}(?:examples?|demo(?:nstrat\w+)?|self-?test|"
                      r"usage example)\b", re.IGNORECASE)
SETTINGS = re.compile(r"(?:^|/)(?:[^/]*(?:settings|config|constants|defaults)[^/]*|conf)"
                      r"(?:/[^/]*)?\.py$", re.IGNORECASE)
SCAFFOLD = re.compile(r"(?:__init__|settings\w*|\w*config\w*|urls|[aw]sgi|celery\w*|manage|"
                      r"conftest|constants|defaults)\.py$", re.IGNORECASE)
DRAWS = re.compile(r"(?:randint|randrange|getrandbits|randbytes|choices?|sample|uuid[14]|"
                   r"token_\w+|urandom)$")


def code_role(path: str, scope: str = "") -> str:
    path = path.replace("\\", "/")
    if VENDORED.search(path):
        return "vendored"
    if TEST.search(path) or TEST_SCOPE.search(scope):
        return "test"
    if EXAMPLE.search(path) or DEMO_SCOPE.search(scope):
        return "example"
    if TOOLING.search(PurePosixPath(path).as_posix()):
        return "tooling"
    return "product"


def _name(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except (ValueError, RecursionError, AttributeError):
        return ""


def _last(node: ast.AST) -> str:
    return _name(node).rsplit(".", 1)[-1]


class SourceFacts:
    def __init__(self, tree: ast.Module, path: str) -> None:
        self.path = path
        self.parent: dict[ast.AST, ast.AST] = {}
        self.statements: dict[int, list[ast.stmt]] = {}
        self.main: list[tuple[int, int]] = []
        self.assigned: dict[str, ast.expr] = {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parent[child] = node
            if isinstance(node, ast.stmt):
                self.statements.setdefault(node.lineno, []).append(node)
        for stmt in tree.body:
            if isinstance(stmt, ast.If) and "__name__" in _name(stmt.test):
                self.main.append((stmt.lineno, stmt.end_lineno or stmt.lineno))
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        self.assigned[target.id] = stmt.value
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None \
                    and isinstance(stmt.target, ast.Name):
                self.assigned[stmt.target.id] = stmt.value
        self.debug = self._debugs(self.assigned.get("DEBUG"))
        self._scopes = [n for n in ast.walk(tree) if isinstance(n, Scope | ast.ClassDef)]
        self._used: dict[ast.AST, set[str]] = {}

    @staticmethod
    def _debugs(value: ast.expr | None) -> bool:
        """`DEBUG = True`, or `os.getenv("DEBUG", "True") == "True"`: on unless switched off."""
        if isinstance(value, ast.Constant):
            return bool(value.value)
        defaults = [c.args[1] for c in ast.walk(value) if isinstance(c, ast.Call)
                    and len(c.args) > 1 and re.search(r"(?:env|environ\.get|config|bool)$",
                                                      _name(c.func))] if value is not None else []
        return any(isinstance(d, ast.Constant) and str(d.value).lower() in {"true", "1", "on", "yes"}
                   for d in defaults)

    def _at(self, line: int, kind: Any) -> Any:
        """The innermost function or class around a line."""
        found = [n for n in self._scopes if isinstance(n, kind)
                 and n.lineno <= line <= (n.end_lineno or n.lineno)]
        return max(found, key=lambda n: n.lineno, default=None)

    def statement(self, line: int) -> ast.stmt | None:
        """The smallest statement that covers a line; findings point at a call inside one."""
        for back in range(line, max(0, line - 40), -1):
            for node in reversed(self.statements.get(back, [])):
                if (node.end_lineno or node.lineno) >= line and not isinstance(
                        node, Scope | ast.ClassDef | ast.If | ast.For | ast.While | ast.With
                        | ast.Try):
                    return node
        return None

    def _operations(self, node: ast.AST) -> set[str]:
        if node in self._used:
            return self._used[node]
        out: set[str] = set()
        for item in ast.walk(node):
            if isinstance(item, Scope):
                names = [item.name]
            elif isinstance(item, ast.Call):
                names = [_last(item.func)]
            else:
                continue
            for name in names:
                if DECRYPTS.match(name):
                    out.add("decrypt")
                elif ENCRYPTS.match(name):
                    out.add("encrypt")
                elif name in COMPARES:
                    out.add("verify")
        self._used[node] = out
        return out

    def does(self, line: int, api: str) -> list[str]:
        """A token or web-session API says what it does; otherwise what the function around it
        calls, and for `self._cipher = Fernet(KEY)` what the class does with it."""
        if re.search(r"(?:^|\.)jwt\.encode$|secret_key$|Serializer$|Signer$", api):
            return ["sign"]
        if re.search(r"(?:^|\.)jwt\.decode$", api):
            return ["verify"]
        last = api.rsplit(".", 1)[-1]
        if DECRYPTS.match(last):
            return ["decrypt"]
        if ENCRYPTS.match(last):
            return ["encrypt"]
        function, owner = self._at(line, Scope), self._at(line, ast.ClassDef)
        out = self._operations(function) if function is not None else set()
        if not out & {"encrypt", "decrypt"} and owner is not None:
            out = out | (self._operations(owner) & {"encrypt", "decrypt"})
        return sorted(out)

    def _value(self, name: str, function: ast.AST | None) -> ast.expr | None:
        for node in ast.walk(function) if function is not None else ():
            if isinstance(node, ast.Assign) and any(_name(t) == name for t in node.targets):
                return node.value
        return None

    def key_kind(self, line: int, fixed_lines: set[int]) -> str:
        """How long the key that goes with a nonce lives, as far as this function shows."""
        statement, function = self.statement(line), self._at(line, Scope)
        if statement is None:
            return "given"
        if any(statement.lineno <= n <= (statement.end_lineno or statement.lineno)
               for n in fixed_lines):
            return "fixed"
        key = None
        for call in (n for n in ast.walk(statement) if isinstance(n, ast.Call)):
            if CIPHERS.search(_name(call.func)) or call.keywords and any(
                    k.arg == "key" for k in call.keywords):
                key = next((k.value for k in call.keywords if k.arg == "key"),
                           call.args[0] if call.args else None)
            elif isinstance(call.func, ast.Attribute) and call.func.attr in {
                    "encrypt", "encrypt_and_digest"}:
                key = call.func.value  # `aead.encrypt(nonce, ...)`: the object holds the key
            if key is not None:
                break
        return self._lifetime(key, function, 0)

    def _lifetime(self, key: ast.expr | None, function: ast.AST | None, depth: int) -> str:
        if key is None or depth > 4:
            return "given"
        if isinstance(key, ast.Constant):
            return "fixed"
        if isinstance(key, ast.Attribute):
            return "held" if _name(key).startswith(("self.", "cls.")) else "given"
        if isinstance(key, ast.Subscript):
            return self._lifetime(key.value, function, depth + 1)
        if isinstance(key, ast.Call):
            func = _name(key.func)
            if CIPHERS.search(func):
                return self._lifetime(key.args[0] if key.args else None, function, depth + 1)
            if FRESH.search(func):
                return "fresh"
            if DERIVES.search(func):  # as new as what goes in: a password gives the same key again
                parts = [*key.args, *(k.value for k in key.keywords)]
                if isinstance(key.func, ast.Attribute):
                    parts.append(key.func.value)
                return "fresh" if any(self._lifetime(p, function, depth + 1) == "fresh"
                                      for p in parts) else "given"
            return self._lifetime(key.args[0], function, depth + 1) if key.args else "given"
        if isinstance(key, ast.Name):
            local = self._value(key.id, function)
            if local is not None:
                return self._lifetime(local, function, depth + 1)
            if key.id in self.assigned:
                return ("fixed" if isinstance(self.assigned[key.id], ast.Constant) else "held")
        return "given"

    def mode(self, line: int, api: str) -> str:
        statement = self.statement(line)
        texts = (api, _name(statement) if statement is not None else "")
        for pattern in (NAMED_MODE, MODES):  # `_ccm_cbc = AES.new(k, MODE_CBC, iv)` is CBC
            for text in texts:
                match = pattern.search(text)
                if match:
                    return next(g for g in match.groups() if g).upper()
        return ""

    def module_value(self, line: int) -> tuple[str, str]:
        """(literal | environment_default | runtime, name) for `SECRET_KEY = ...`."""
        statement = self.statement(line)
        value = getattr(statement, "value", None)
        targets = getattr(statement, "targets", None) or [getattr(statement, "target", None)]
        name = _last(targets[0]) if targets and targets[0] is not None else ""
        return self._origin(value), name

    def _origin(self, value: ast.expr | None) -> str:
        if value is None:
            return "runtime"
        reads = [c for c in ast.walk(value) if isinstance(c, ast.Call)
                 and re.search(r"(?:getenv|environ\.get|(?:^|\.)config|env(?:\.\w+)?)$",
                               _name(c.func))]
        for call in reads:
            fallback = call.args[1] if len(call.args) > 1 else next(
                (k.value for k in call.keywords if k.arg == "default"), None)
            if isinstance(fallback, ast.Constant) and isinstance(fallback.value, str | bytes) \
                    and fallback.value:
                return "environment_default"
        if isinstance(value, ast.BoolOp) and any(
                isinstance(v, ast.Constant) and v.value for v in value.values):
            return "environment_default"
        if reads or any(isinstance(n, ast.Call | ast.Subscript | ast.JoinedStr)
                        and re.search(r"environ|open|read|secrets|urandom|getenv|token_",
                                      _name(n)) for n in ast.walk(value)):
            return "runtime"
        return "literal" if any(isinstance(n, ast.Constant) and isinstance(n.value, str | bytes)
                                for n in ast.walk(value)) else "runtime"

    def key_origin(self, line: int) -> str:
        """`jwt.encode(x, SECRET)` with `SECRET = os.getenv("S", "dev")`: a default, which holds
        only where the deployment sets nothing."""
        statement = self.statement(line)
        if statement is None:
            return ""
        for node in ast.walk(statement):
            if isinstance(node, ast.Name) and node.id in self.assigned \
                    and self._origin(self.assigned[node.id]) == "environment_default":
                return "environment_default"
        return "environment_default" if self._origin(
            getattr(statement, "value", None)) == "environment_default" else ""

    CHARSETS = (("ascii_letters", 52), ("ascii_lowercase", 26), ("ascii_uppercase", 26),
                ("hexdigits", 16), ("punctuation", 32), ("printable", 100))

    def keyspace_bits(self, line: int) -> float | None:
        """`randint(0, 99999)` is 17 bits, `"".join(choice(ascii_letters) for _ in range(6))` 34;
        None when the size is not written in the code."""
        statement = self.statement(line)
        draws = [n for n in ast.walk(statement) if isinstance(n, ast.Call)
                 and DRAWS.search(_name(n.func))] if statement is not None else []
        # several draws in one statement, or more added below, make a larger value than one draw
        if len(draws) != 1 or self._grows(line):
            return None
        call = draws[0]
        last = _last(call.func)
        numbers = [a.value for a in call.args if isinstance(a, ast.Constant)
                   and isinstance(a.value, int) and not isinstance(a.value, bool)]
        size: float | None = None
        if last == "getrandbits" and numbers:
            size = float(numbers[0])
        elif last == "randbytes" and numbers:
            size = 8.0 * numbers[0]
        elif last in ("randint", "randrange") and numbers and len(numbers) == len(call.args):
            low, high = (0, numbers[0]) if len(numbers) == 1 else (numbers[0], numbers[1])
            size = math.log2(max(2, high - low + (last == "randint")))
        elif last in ("choice", "choices", "sample") and call.args:
            text = _name(call.args[0])
            source = call.args[0]
            if isinstance(source, ast.Constant) and isinstance(source.value, str):
                letters = len(set(source.value))
            else:
                letters = sum(n for word, n in self.CHARSETS if word in text) + (
                    10 if re.search(r"(?<!hex)digits", text) else 0)
            if letters > 1:
                size = math.log2(letters)
        if size is None:
            return None
        repeats: ast.expr | None = None
        if last in ("choices", "sample"):
            repeats = next((k.value for k in call.keywords if k.arg == "k"),
                           call.args[1] if len(call.args) > 1 and last == "sample" else None)
        else:
            above = self.parent.get(call)
            while above is not None and above is not statement and not isinstance(
                    above, ast.GeneratorExp | ast.ListComp):
                above = self.parent.get(above)
            if not isinstance(above, ast.GeneratorExp | ast.ListComp):
                return round(size, 1)
            over = above.generators[0].iter
            repeats = over.args[-1] if isinstance(over, ast.Call) and over.args else None
        if isinstance(repeats, ast.Constant) and isinstance(repeats.value, int):
            return round(size * repeats.value, 1)
        return None

    def _grows(self, line: int) -> bool:
        """`key = str(randint(..))` followed by `key += "-" + uuid4()` or `parts.append(...)`."""
        statement, function = self.statement(line), self._at(line, Scope)
        targets = {_name(t) for t in getattr(statement, "targets", None) or [
            getattr(statement, "target", None)] if t is not None}
        value = getattr(statement, "value", None)
        if value is not None and any(_name(n) in targets for n in ast.walk(value)
                                     if isinstance(n, ast.Name | ast.Attribute)):
            return True  # `password = password + choice(..)` in a loop
        for node in ast.walk(function) if function is not None and targets else ():
            if isinstance(node, ast.AugAssign) and _name(node.target) in targets:
                return True
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"append", "extend", "insert", "update"}
                    and _name(node.func.value) in targets):
                return True
        return False

    def only_constants(self, line: int) -> bool:
        """Everything the function encrypts is written in the code, as for a key check value."""
        function, statement = self._at(line, Scope), self.statement(line)
        if any(isinstance(t, ast.Attribute) for t in getattr(statement, "targets", ())):
            return False  # `self._mac = AES.new(..)`: other methods feed it too
        fed = [c.args for c in ast.walk(function) if isinstance(c, ast.Call) and c.args
               and _last(c.func) in {"update", "encrypt", "update_into"}
               ] if function is not None else []
        return bool(fed) and all(not any(isinstance(n, ast.Name | ast.Attribute | ast.Call)
                                         for a in args for n in ast.walk(a)) for args in fed)

    def runs_on_import(self, line: int) -> bool:
        """`print(encrypt("hello", KEY))` left at the end of a module: a trial of the function on
        text that is in the code as well."""
        statement = self.statement(line)
        if statement is None or self._at(line, Scope | ast.ClassDef) is not None:
            return False
        calls = [c for c in ast.walk(statement) if isinstance(c, ast.Call)
                 and ENCRYPTS.match(_last(c.func))]
        return bool(calls) and all(c.args and all(
            isinstance(a, ast.Constant) or isinstance(a, ast.Name)
            and isinstance(self.assigned.get(a.id), ast.Constant) for a in c.args) for c in calls)

    def stands_in(self, line: int) -> bool:
        """`hmac.new(key.secret if key else b"\\0" * 32, ..)` then `if .. or key is None: return`:
        the constant keeps the timing equal and what it signs is refused."""
        statement, function = self.statement(line), self._at(line, Scope)
        if statement is None or function is None:
            return False
        for choice in (n for n in ast.walk(statement) if isinstance(n, ast.IfExp)):
            name = _name(choice.test).removesuffix(" is not None")
            for check in ast.walk(function):
                if isinstance(check, ast.If) and check.lineno > line and re.search(
                        rf"(?:^|or \(?){re.escape(name)} is None|not {re.escape(name)}\b",
                        _name(check.test)) and isinstance(check.body[0], ast.Return | ast.Raise):
                    return True
        return False

    def makes_key(self, line: int) -> bool:
        """`file_key = encrypt(password, FIXED)`: the result is a key, not protected data."""
        statement = self.statement(line)
        return any(re.search(r"(?:key|kek|dek|secret)$", _last(t), re.IGNORECASE)
                   for t in getattr(statement, "targets", ()) if not isinstance(t, ast.Tuple))

    def secret_use(self, line: int, signs: set[int]) -> str:
        """Where a module-level secret goes: `token` when a signing call in this file names it,
        `settings` when it stands in a configuration file that a web framework reads."""
        statement = self.statement(line)
        names = {_name(t) for t in getattr(statement, "targets", None) or [
            getattr(statement, "target", None)] if t is not None}
        for at in signs:
            call = self.statement(at)
            if call is not None and any(isinstance(n, ast.Name) and n.id in names
                                        for n in ast.walk(call)):
                return "token"
        return "settings" if SETTINGS.search(self.path) else ""

    def enclosing(self, line: int) -> list[str]:
        return [n.name for n in self._scopes if isinstance(n, Scope)
                and n.lineno <= line <= (n.end_lineno or n.lineno)]

    def is_placeholder(self, line: int) -> bool:
        """`SECRET_KEY = "{{ secret_key }}"` in a project template: filled in for each project."""
        value = getattr(self.statement(line), "value", None)
        return (isinstance(value, ast.Constant) and isinstance(value.value, str)
                and PLACEHOLDER.match(value.value) is not None)

    def _spelled(self, node: ast.AST, line: int) -> list[str]:
        """The string constants in an expression, following names one step."""
        out, function = [], self._at(line, Scope)
        for item in ast.walk(node):
            value: ast.expr | None = None
            if isinstance(item, ast.Name):
                value = self._value(item.id, function) or self.assigned.get(item.id)
            for part in ast.walk(value) if value is not None else (item,):
                if isinstance(part, ast.Constant) and isinstance(part.value, str | bytes):
                    out.append(part.value if isinstance(part.value, str)
                               else part.value.decode("latin-1"))
        return out

    def no_secret(self, line: int) -> bool:
        """`jwt.decode(t, PUBLIC_KEY, ["RS256"])`, or a filler key beside `verify_signature: False`:
        the constant handed to the token library is not a secret key."""
        statement = self.statement(line)
        calls = [c for c in ast.walk(statement) if isinstance(c, ast.Call)
                 and re.search(r"(?:^|\.)decode$", _name(c.func))] if statement is not None else []
        for call in calls:
            if any(re.search(r"BEGIN (?:\w+ )?PUBLIC KEY|BEGIN CERTIFICATE", text)
                   for text in self._spelled(call, line)):
                return True
            text = _name(call).replace("'", "").replace('"', "")
            if re.search(r"verify_signature(?:: ?|=)False|\bverify=False", text):
                return True
        return False

    def says_unused(self, line: int) -> bool:
        statement = self.statement(line)
        return statement is not None and any(
            isinstance(n, ast.Constant) and isinstance(n.value, str)
            and re.search(r"\b(?:unused|not[ _-]used)\b", n.value, re.IGNORECASE)
            for n in ast.walk(statement))

    def target_name(self, line: int) -> str:
        statement = self.statement(line)
        targets = getattr(statement, "targets", None) or [getattr(statement, "target", None)]
        if targets[0] is not None:
            return _last(targets[0])
        function = self._at(line, Scope)
        return function.name if function is not None else ""


def annotate(tree: ast.Module, path: str, findings: list[Finding],
             source: str = "") -> list[Finding]:
    if not findings:
        return findings
    facts = SourceFacts(tree, path)
    findings = [f for f in findings if f.rule_id != "KN001" or not facts.no_secret(f.location.line)]
    fixed = {f.location.line for f in findings if f.rule_id == "KN001"}
    shown = bool(DEMO_FILE.search("\n".join(source.splitlines()[:6])))  # `# Example app`
    signs = {f.location.line for f in findings if f.rule_id == "KN001" and set(
        facts.does(f.location.line, str(f.evidence.get("api") or ""))) & {"sign", "verify"}}
    for finding in findings:
        line, evidence = finding.location.line, finding.evidence
        api = str(evidence.get("api") or "")
        function = facts._at(line, Scope)
        roles = [code_role(path, name) for name in facts.enclosing(line)] or [code_role(path)]
        role = next((r for r in roles if r != "product"), "product")
        if role == "product" and any(a <= line <= b for a, b in facts.main):
            role = "example"  # under `if __name__ == "__main__"`
        if role == "product" and shown:
            role = "example"
        if role == "product" and function is not None and DEMO_DOC.search(
                ast.get_docstring(function) or ""):
            role = "example"
        out: dict[str, Any] = {"code": role, "does": facts.does(line, api)}
        if (evidence.get("reason_codes") or [""])[0] == "IV_TAKEN_FROM_KEY" and (
                name := iv_set_by(path, source, facts.enclosing(line))):
            out["protocol"] = name
        if finding.rule_id == "KN001" and facts.key_origin(line):
            out["value"] = facts.key_origin(line)
        elif finding.rule_id == "KN003":
            out["key"], out["mode"] = facts.key_kind(line, fixed), facts.mode(line, api)
            if facts.only_constants(line):
                out["input"] = "fixed"
        elif finding.rule_id == "KN006":
            out["value"], out["name"] = facts.module_value(line)
            out["used"] = facts.secret_use(line, signs)
        elif finding.rule_id == "KN002":
            out["name"], bits = facts.target_name(line), facts.keyspace_bits(line)
            if bits is not None:
                out["keyspace_bits"] = bits
        if finding.rule_id == "KN001" and facts.makes_key(line):
            out["result"] = "key"
        if finding.rule_id in ("KN001", "KN006"):
            if facts.debug:
                out["debug"] = True
            if facts.is_placeholder(line):
                out["value"] = "template"
            if facts.says_unused(line):
                out["stated"] = "unused"
            elif facts.stands_in(line):
                out["stated"] = "refused"
            if facts.runs_on_import(line):
                out["input"] = "fixed"
        evidence["facts"] = out
    return findings


IDENTITY = re.compile(r"user|role|admin|e-?mail|name|login|logged|auth|token|account|uid|perm",
                      re.IGNORECASE)
KEEPS_LOGIN = {"login_user", "LoginManager", "SessionMiddleware"}


def _signs_in(tree: ast.Module) -> bool:
    """The signed cookie decides who the caller is: `session["user_id"]`, Flask-Login, or Django
    with sessions or tokens installed. A flashed message, a form token or a random session number
    that the server looks up gives a forger nothing."""
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and any(a.name in KEEPS_LOGIN for a in node.names):
            return True
        if isinstance(node, ast.Attribute) and node.attr in KEEPS_LOGIN:
            return True
        key: ast.AST | None = None
        if isinstance(node, ast.Subscript) and re.fullmatch(
                r"(?:flask\.|request\.)?session", _name(node.value)):
            key = node.slice
        elif isinstance(node, ast.Call) and node.args and re.fullmatch(
                r"(?:flask\.|request\.)?session\.get", _name(node.func)):
            key = node.args[0]
        if isinstance(key, ast.Constant) and IDENTITY.search(str(key.value)):
            return True
    return any(re.search(r"sessions$|jwt|authtoken|knox|oauth|allauth", n.value, re.IGNORECASE)
               for stmt in tree.body for t in getattr(stmt, "targets", ())
               if _name(t).endswith("_APPS") for n in ast.walk(stmt)
               if isinstance(n, ast.Constant) and isinstance(n.value, str))


def _signs_with_setting(tree: ast.Module) -> bool:
    """`jwt.encode(.., key=current_app.config["SECRET_KEY"])`, `Signer(settings.SECRET_KEY)`."""
    return any(isinstance(node, ast.Call) and re.search(
        r"(?:jwt\.(?:en|de)code|Serializer|Signer|hmac\.new)$", _name(node.func))
        and "SECRET_KEY" in _name(node) for node in ast.walk(tree))


def note_project(trees: dict[str, ast.Module], findings: list[Finding]) -> None:
    """What only the whole project shows. A file that encrypts with a fixed key and never decrypts
    speaks the protocol of another system. A web secret matters where a web application runs."""
    alone = len(trees) < 2  # one uploaded file: what is missing may be in the files not sent
    calls = {path: {_last(n.func) if isinstance(n, ast.Call) else n.name
                    for n in ast.walk(tree) if isinstance(n, ast.Call | Scope)}
             for path, tree in trees.items()}
    readers = {path for path, names in calls.items() if any(DECRYPTS.match(n) for n in names)}
    folders = {PurePosixPath(f.location.path).parent for f in findings if f.rule_id == "KN001"
               and "decrypt" in (f.evidence.get("facts") or {}).get("does", ())
               and "encrypt" not in f.evidence["facts"]["does"]}  # the matching half next door
    served = any(re.search(r"(?:^|/)[aw]sgi\.py$", p) for p in trees) or any(
        names & {"Flask", "FastAPI", "Sanic", "Quart", "Starlette"} for names in calls.values())
    sessions = any(_signs_in(tree) or _signs_with_setting(tree) for tree in trees.values())
    # settings that list their own applications answer for themselves
    lists_apps = {p: _signs_in(tree) for p, tree in trees.items() if any(
        _name(t).endswith("INSTALLED_APPS") for s in tree.body for t in getattr(s, "targets", ()))}
    packaged = any(PurePosixPath(p).name == "setup.py" for p in trees)

    def beside_a_library(path: str) -> bool:
        """`config/settings.py` that only runs the tests of a package published by setup.py."""
        home = PurePosixPath(path).parent
        return packaged and all(SCAFFOLD.match(PurePosixPath(p).name) for p in trees
                                if home in PurePosixPath(p).parents)

    for finding in findings:
        facts, path = finding.evidence.get("facts") or {}, finding.location.path
        if finding.rule_id == "KN001" and facts.get("does") == ["encrypt"] \
                and not alone and path not in readers and PurePosixPath(path).parent not in folders:
            facts["reader"] = "elsewhere"
        elif facts.get("used") == "settings" and not alone and (
                not served or beside_a_library(path)):
            facts["used"] = "library"
        elif not lists_apps.get(path, sessions) and (facts.get("used") == "settings" or (
                finding.rule_id == "KN001" and re.search(
                    r"secret_key$|SECRET_KEY", str(finding.evidence.get("api"))))):
            facts["stated"] = "no_session"


# Protocols and formats that fix the cipher, IV or constant themselves: both ends have to use the
# same one. Words of the package, class and method names; ``text`` also asks the file for a value
# that only this protocol has. Sources: MS-NLMP, ICAO 9303-11, RFC 1421, 2759, 3414, 4120, 4253,
# 5297, 5649, 6143, 7748/Noise, 8452, 9001, ISO 32000-2, BIP 32, MS-SMB2, tor-spec,
# APPNOTE (ZIP), GlobalPlatform 2.3, ANSI X9.24.
_PROTOCOLS = tuple((name, re.compile(words), re.compile(value) if value else None) for
                   name, words, value in (
    ("NTLM", r"\bntlm\w*|\blan ?man(?:ager)?\b|\blm (?:hash|response|v ?[12])|\bnt ?hash\b", ""),
    ("MS-CHAP", r"\bms ?chap", ""),
    ("ARAP", r"\barap\b", ""),
    ("SNMPv3", r"\bsnmp|\busm\b", ""),
    ("Kerberos", r"\bkerberos|\bkrb ?5?\b", ""),
    ("SMB/CIFS", r"\bj?cifs\b|\bsmb ?[123]?\b", ""),
    ("Tor", r"\btor (?:stream|onion|ntor|relay|cell)|\bntor\b|\bonion\b", ""),
    ("ZIP mã hóa AES", r"\bzip\w*\b.*\b(?:aes|crypt|encrypt|cipher)|\bwin ?zip\b", ""),
    ("SSH", r"\bssh ?2?\b|\bjsch\b|\bsshd\b", ""),
    ("VNC (RFB)", r"\bvnc\b|\brfb\b", ""),
    ("hộ chiếu điện tử (ICAO 9303)", (r"\bmrtd|\bjmrtd|\bicao|\bbac (?:key|proto|apdu)|"
     r"\bpace (?:proto|info|step|key)|\bsecure messaging"), ""),
    ("GlobalPlatform", r"\bscp ?0[123]\b|\bglobal ?platform", ""),
    ("DUKPT", r"\bdukpt\b", ""),
    ("PEM cũ (RFC 1421)", r"", r"DEK-Info|Proc-Type"),
    ("PKCS#1/PKCS#8 của OpenSSL", r"\bpkcs ?[18] ?encrypted|\bopen ?ssl (?:pbe|pem|key)", ""),
    ("PDF", r"\bpdf\b.*\b(?:security|encrypt|crypt|derivation|handler)", ""),
    ("EBICS", r"\bebics\b", ""),
    ("QUIC", r"\bquic\b", ""),
    ("Noise/WireGuard", r"\bnoise\b|\bwire ?guard\b", r"Noise_[A-Z]{2}|WireGuard v1"),
    ("ví phân cấp BIP 32", r"\bbip ?32\b|\bslip ?0?0?10\b|\bhd ?(?:utils|wallet|key)|\bhd\b",
     r"\"(?:Bitcoin|ed25519|Nist256p1) seed\""),
    ("CMAC, AES-SIV, XTS, FF1 hoặc bọc khóa",
     r"\b(?:cmac|siv|xts|eax|ff[13]|key ?wrap|ctr ?drbg|s2v)\b", ""),
    ("một chế độ khác xây trên từng khối AES (GCM, CTR)",
     r"\bx?aes ?\d* ?(?:gcm|ctr)\b|\bcounter\b|\b(?:\w+crypt|process|raw) block\b|\bstream cipher\b",
     ""),
))
_FIXED_BY_PROTOCOL = {"KN003", "KN013", "KN031", "KN033", "KN034"}


def _words(name: str) -> str:
    """`auth/NTLMEngineImpl#lmHash` -> `auth ntlm engine impl lm hash`."""
    name = re.sub(r"(?<=[a-z\d])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", name)
    return re.sub(r"[^a-z\d]+", " ", name.lower())


def java_protocol(source: str, path: str, function: str, rule_id: str, algorithm: str = "") -> str:
    """The published protocol that decides this value, or an empty string."""
    near = "/".join(path.removesuffix(".java").split("/")[-3:])  # two packages and the class
    where = _words(f"{near}#{function}")
    for name, words, value in _PROTOCOLS:
        named = bool(words.pattern) and bool(words.search(where))
        shown = value is not None and bool(value.search(source))
        # a fixed key is only excused by the published constant itself, never by a name
        if name.startswith("một chế độ") and "ECB/NOPADDING" not in algorithm.upper():
            continue  # ECB of one bare block is how such a mode is written
        if shown if rule_id == "KN001" else named or shown:
            return name
    return ""


# message formats whose published rules say that the CBC IV is made from the key (WeCom and DingTalk
# callbacks start the plaintext with 16 random bytes), and the RFC 3961 string-to-key of DES
_IV_FROM_KEY = (
    ("WeChat, WeCom hoặc DingTalk", re.compile(
        r"\b(?:wechat\w*|weixin|wecom|wework|wx ?biz|biz ?msg|dingtalk|ding ?ding|corp ?id|"
        r"network bytes? order)\b")),
    ("Kerberos (RFC 3961)", re.compile(r"\b(?:string ?to ?key|rfc ?3961|krb5?|kerberos)\b")))


def iv_set_by(path: str, source: str, names: list[str]) -> str:
    where = _words(f"{path}#{'#'.join(names)}\n{source}")
    return next((name for name, words in _IV_FROM_KEY if words.search(where)), "")


_CAPABILITY = re.compile(r"(?:is|has|can|supports?|check)(?=[A-Z])")  # `isUnlimitedJurisdiction()`


def _method_before(source: str, function: str, line: int) -> str:
    """Text from the head of the method that holds this line down to the line itself."""
    lines = source.splitlines()[:line]
    head = re.compile(rf"\b{re.escape(function)}\s*\([^;]*$")
    start = next((i for i in range(len(lines) - 1, -1, -1) if head.search(lines[i])), 0)
    return "\n".join(lines[start:])


def annotate_java(source: str, path: str, findings: list[Finding]) -> None:
    """What each Java finding is used for: the engine follows ciphers and IVs to `init`; where it
    could not, the directions named in the file are all that is known."""
    does = [name for name, pattern in (
        ("encrypt", r"\b(?:ENCRYPT|WRAP)_MODE\b"), ("decrypt", r"\b(?:DECRYPT|UNWRAP)_MODE\b"),
        ("sign", r"\bMac\.getInstance\b|\binitSign\b"), ("verify", r"\binitVerify\b"))
        if re.search(pattern, source)]
    for finding in findings:
        if finding.location.path == path:
            facts = finding.evidence["facts"] = {"code": code_role(path), "does": does}
            line, reason = finding.location.line, finding.evidence["reason_codes"][0]
            rule, api = finding.rule_id, str(finding.evidence.get("api"))
            function = str(finding.evidence.get("function"))
            if rule in ("KN003", "KN013", "KN031") and finding.evidence.get("used_to"):
                facts["does"] = finding.evidence["used_to"]
            elif rule == "KN031" and api.startswith("SecretKeyFactory"):
                ciphers = [f.evidence.get("used_to") for f in findings if f.rule_id == rule
                           and f.location.path == path and f.evidence.get("function") == function
                           and str(f.evidence.get("api")).startswith("Cipher")]
                if ciphers and all(c == ["decrypt"] for c in ciphers):
                    facts["does"] = ["decrypt"]
            if (rule in _FIXED_BY_PROTOCOL or reason == "KEY_CONSTANT") and (
                    protocol := java_protocol(source, path, function, rule,
                                             str(finding.evidence.get("algorithm")))):
                facts["protocol"] = protocol
            near = "\n".join(source.splitlines()[max(0, line - 9):line + 4])
            if reason == "KEYSTORE_PASSWORD_CONSTANT" and not re.search(r"\.\s*store\s*\(", source) \
                    and finding.evidence["api"] == "KeyStore.setKeyEntry":
                facts["stated"] = "in_memory"
            elif reason == "KEYSTORE_PASSWORD_CONSTANT" and api == "KeyStore.store":
                method = _method_before(source, function, line)
                if "setCertificateEntry" in method and "setKeyEntry" not in method:
                    facts["stated"] = "certificates_only"
            elif rule in ("KN013", "KN031") and _CAPABILITY.match(function):
                facts["stated"] = "capability"
            elif reason == "KEY_CONSTANT" and re.search(r"hkdf|5869", source, re.IGNORECASE) \
                    and re.search(r"\bsalt\b", near) and re.search(r"new\s+byte\s*\[", near):
                facts["stated"] = "no_salt"
