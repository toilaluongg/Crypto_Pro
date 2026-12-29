"""What the cryptographic libraries of the JavaScript world do with the values handed to them.

Covered: node:crypto, WebCrypto, crypto-js, jsonwebtoken, jwt-simple, jose, node-forge, tweetnacl,
libsodium-wrappers, and the middleware that takes a signing secret. Each entry follows the
library's own documentation. A call that is not listed returns an unknown value and reports nothing.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import ClassVar

from tree_sitter import Node

from ..naming import key_name, meaning, secret_name, words
from .interpreter import Frame, Interpreter
from .memory import FILE_READERS, FILE_WRITERS
from .program import (
    FUNCTIONS,
    Module,
    callee_of,
    function_name,
    is_await,
    last_name,
    parameters,
    pattern_names,
    text,
    walk,
)
from .values import (
    DATA,
    NOTES,
    NULL,
    PRNG,
    REST,
    STRONG,
    TIME,
    UNKNOWN,
    Atom,
    Obj,
    State,
    Value,
    concrete,
    const,
    derive,
    held,
    join,
    origins,
)

MIN_ITERATIONS = 1000
PACKAGES = {
    "crypto": "crypto", "crypto-js": "#cryptojs", "jsonwebtoken": "#jwt", "jose": "#jose",
    "node-forge": "#forge", "tweetnacl": "#nacl", "jwt-simple": "#jwtsimple",
    "libsodium-wrappers": "#sodium", "libsodium-wrappers-sumo": "#sodium", "sodium-native": "#sodium",
    "express-session": "#session", "cookie-session": "#cookiesession",
    "cookie-parser": "#cookieparser", "express-jwt": "#expressjwt", "koa-jwt": "#expressjwt",
    "passport-jwt": "#passportjwt", "@nestjs/jwt": "#nestjwt", "randombytes": "crypto.randomBytes",
    "util": "util", "buffer": "", "buffer/": "", "safe-buffer": "", "safer-buffer": "",
    "crypto-es": "#cryptojs", "crypto-browserify": "crypto", "create-hash": "crypto.createHash",
    "create-hmac": "crypto.createHmac", "process": "process", "perf_hooks": "", "uuid": "#uuid",
    "aes-js": "#aesjs", "@fastify/jwt": "#fastify", "fastify-jwt": "#fastify",
    "@fastify/session": "#fastify", "@fastify/secure-session": "#fastify",
    "nanoid": "#nanoid", "@noble/ciphers": "#noble", "@noble/hashes": "#noble",
}
GLOBALS = {"CryptoJS": "#cryptojs", "forge": "#forge", "nacl": "#nacl", "sodium": "#sodium",
           "msCrypto": "crypto", "webkitCrypto": "crypto"}
_SHORT = {"enc-utf8": "enc.Utf8", "enc-hex": "enc.Hex", "enc-base64": "enc.Base64",
          "enc-latin1": "enc.Latin1", "enc-utf16": "enc.Utf16", "mode-ecb": "mode.ECB",
          "mode-ctr": "mode.CTR", "mode-cfb": "mode.CFB", "mode-ofb": "mode.OFB",
          "tripledes": "TripleDES", "rabbit": "Rabbit", "pbkdf2": "PBKDF2", "evpkdf": "EvpKDF",
          "core": "", "index": "", "crypto-js": ""}
BROKEN_CIPHERS = re.compile(r"^(?:des(?!-?ede)|desx|rc4|rc2|bf|blowfish|arcfour)", re.IGNORECASE)
OLD_CIPHERS = re.compile(r"^(?:des|rc4|rc2|bf|blowfish|arcfour|3des)", re.IGNORECASE)
BROKEN_HASHES = {"md4", "md5", "sha1", "sha-1", "rsa-sha1", "rsa-md5", "ripemd", "rsa-md4", "sha"}
FAST_HASHES = BROKEN_HASHES | {"sha224", "sha256", "sha384", "sha512", "sha3-256", "sha3-512"}
SMALL_GROUPS = {"modp1", "modp2", "modp5"}
SMALL_CURVES = re.compile(r"(?:secp|sect|prime|brainpoolP|c2pnb|c2tnb|wap-wsg-idm-ecid-wtls)?"
                          r"(1[0-9]{2}|20[0-9])", re.IGNORECASE)
PUBLIC = re.compile(r"BEGIN (?:\w+ )?PUBLIC KEY|BEGIN CERTIFICATE|^ssh-|\.pub(?:$|\W)|\.pem$|\.crt$")
# a fixed HMAC key that only separates purposes: `HMAC("Bitcoin seed", seed)`, "app/keys/v1"
# HMAC with a fixed key is how these derive keys: HKDF-Extract, the start of a DRBG, Noise
DERIVES = re.compile(r"hkdf|drbg|extract|expand|mixkey|(?:^|_)prf", re.IGNORECASE)
# HMAC under a fixed key that names a file or a row, not one that signs
NAMES_A_THING = re.compile(r"(?:path|name|label|slug|fingerprint)$", re.IGNORECASE)
# one block of a larger construction: CMAC, key wrap, header protection
ONE_BLOCK = re.compile(r"cmac|subkey|(?:crypt|aes|cipher|ecb)\w*block|block\w*crypt|headerprotect",
                       re.IGNORECASE)
LABEL = re.compile(r"\bseed\b|^Noise_|(?:^|[/:._ -])v\d+$|/v\d+/", re.IGNORECASE)
PLACEHOLDER = re.compile(r"^\s*(?:\{\{.*\}\}|\$?\{\w+\}|<[\w -]+>|%%\w+%%|__\w+__|<%.*%>)\s*$")
ENCRYPTING = {"encrypt", "wrapKey"}
NOT_REAL = {"dev", "test", "example", "demo", "mock", "sample", "dummy", "empty", "placeholder",
            "cache"}
LOGIN = re.compile(r"oauth|authorize|redirect_?uri|openid", re.IGNORECASE)  # `state` is a secret there
CONFIG_LAST = {("jwt", "secret"), ("session", "secret"), ("token", "secret"), ("cookie", "secret"),
               ("secret", "key"), ("encryption", "key"), ("private", "key"), ("signing", "key"),
               ("signing", "secret"), ("jwt", "key"), ("auth", "secret"), ("app", "secret"),
               ("hmac", "key"), ("hmac", "secret"), ("aes", "key"), ("crypto", "key"),
               ("master", "key"), ("access", "secret"), ("refresh", "secret")}
_NOBLE = {"gcm": "GCM", "cbc": "CBC", "ctr": "CTR", "cfb": "CFB", "ecb": "ECB", "siv": "SIV",
          "gcmsiv": "SIV", "aessiv": "SIV", "chacha20poly1305": "CHACHA20",
          "xchacha20poly1305": "CHACHA20", "chacha20": "CHACHA20", "xchacha20": "CHACHA20",
          "xsalsa20poly1305": "SECRETBOX", "secretbox": "SECRETBOX", "salsa20": "SECRETBOX",
          "xsalsa20": "SECRETBOX"}
_KEEPS = {"toString", "slice", "substring", "substr", "subarray", "trim", "trimEnd", "trimStart",
          "toUpperCase", "toLowerCase", "normalize", "valueOf", "toFixed", "getTime", "toISOString",
          "toJSON", "reverse", "sort", "split", "match", "toLocaleString", "readUInt32BE",
          "readUInt32LE", "readUInt8", "readInt32BE", "readUIntBE", "toHex", "bytes", "getBytes",
          "getMilliseconds", "getSeconds", "getUTCMilliseconds", "data", "at", "replaceAll", "pop",
          "shift", "copy", "clone", "getMinutes", "unix", "flat", "readBigUInt64BE", "export",
          "toBase64", "toBytes", "big"}
_MIXES = {"concat", "padStart", "padEnd", "replace", "join", "repeat"}
_PICKS = {"charAt", "charCodeAt", "codePointAt"}
_TIME_CALLS = {"Date.now", "performance.now", "process.hrtime", "process.hrtime.bigint",
               "process.uptime"}


# the name or the arithmetic of a size: `ivLength`, `opts.keySize`, `bits / 8`
# HKDF without a salt, and two values that are compared through their MACs
ZERO_IS_FINE = re.compile(r"hkdf|\bprk\b|extract|expand|salt|drbg|\bkdf|ratchet|equal|compare|"
                          r"\bseed", re.IGNORECASE)
# K = HMAC(K, V || 0 || seed): SP 800-90A starts its generator with a key of zeros
DRBG = re.compile(r"((?:this\.)?#?_?[kK](?:ey)?)\s*=\s*(?!function)[^;]*hmac\w*\([^;]*\1\b", re.IGNORECASE)
ONE_KEY = re.compile(r"key|hash|sha\d|bytes|buffer|derive|decode|encode|parse|update", re.IGNORECASE)
STRETCHES = re.compile(r"pbkdf2|scrypt|argon2|hkdf|^derive(?:Key|Bits)$", re.IGNORECASE)
RANDOM = re.compile(r"random|generate|ephemeral|encaps", re.IGNORECASE)
READ_BACK = FILE_READERS | {"getItem", "getPassword"}  # a file, localStorage, the system keychain
TRACKING = re.compile(r"telemetry|analytics|metrics|logg(?:er|ing)|tracking|tracer", re.IGNORECASE)
PER_SESSION = re.compile(r"session|handshake|ephemeral|shared|traffic|channel", re.IGNORECASE)
CLOCK = re.compile(r"Date\.now|new Date|hrtime|performance\.now")
DATED = re.compile(r"\w+: (?:Date\.now\(\)|new Date\(\)[\w.()]*)(?=\s*[,}])")  # a field, no nonce
FILES = re.compile(r"#other\.(?:fs|fs/promises|fs-extra|graceful-fs)(?:\.promises)?\.\w+$")
SIZE = re.compile(r"(?:[lL]en(?:gth)?|LEN(?:GTH)?|[sS]ize|SIZE|[bB]its|BITS|[cC]ount|_BYTES|\bn)\)*$"
                  r"|^[^\[{'\"]*(?:[/*]|>>)\s*\d+\)*$")


PASSWORDS = {("password",), ("passphrase",), ("passwd",), ("pwd",), ("pswrd",), ("passcode",)}
CASES = re.compile(r"(?:test|known|conformance)?_?(?:vectors?|cases|fixtures?|tests|kats?)$",
                   re.IGNORECASE)
STORED_HASH = re.compile(r"\$?(?:scrypt|argon2(?:id|i|d)?|pbkdf2[\w-]*|2[abxy]|bcrypt|[156])\$")


def in_test_data(node: Node | None) -> bool:
    """An entry of `vectors: [...]` or `const testCases = [...]`: published to be compared with."""
    listed = False
    while node is not None:
        if node.type == "array":
            listed = True
        elif listed and node.type in ("pair", "variable_declarator") and CASES.search(text(
                node.child_by_field_name("key") or node.child_by_field_name("name")).strip("'\"")):
            return True
        node = node.parent
    return False


class Untraced(Exception):
    """A step on the way to the key that the code does not show, or that makes a new key."""


@dataclass(frozen=True)
class Place:
    """A function on the way from the cipher back to where the key comes from."""
    frame: Frame
    arguments: tuple[Node, ...] | None = None  # None: called from outside of the project
    caller: Place | None = None
    known: bool = True  # False: the arguments are not those of the call that is shown
    calls: tuple[tuple[tuple[Node, ...], Place], ...] = ()  # when several calls may have run it


class KeyRoute:
    """Follows the text of a key back through helpers, fields and options.

    A key that ends at a parameter of a function called from outside is `given`, one read from a
    file, the environment or a keychain is `stored`. Every branch has to end there. A new key, a
    key of one session, a key derived with a new salt and a call that is not known raise `Untraced`,
    since a nonce may then start from zero again."""

    KEY_AT: ClassVar = {"crypto.createCipheriv": 1, "crypto.subtle.encrypt": 1, "nacl.secretbox": 2,
                        "nacl.box.after": 2}

    def __init__(self, it: Interpreter, state: State) -> None:
        self.it, self.state, self.left = it, state, 300
        self.open: set[tuple] = set()
        self.places: list[Place] = []
        for frame in it.frames:
            shown = frame.site.child_by_field_name("arguments") if frame.site is not None else None
            callee = frame.site.child_by_field_name("function") if frame.site is not None else None
            self.places.append(Place(
                frame, None if frame.site is None else self._listed(shown),
                self.places[-1] if self.places else None,
                not frame.inline and last_name(callee) not in ("call", "apply")))

    @staticmethod
    def _listed(arguments: Node | None) -> tuple[Node, ...]:
        return tuple(a for a in arguments.named_children if a.type != "comment") \
            if arguments is not None else ()

    def ends(self, api: str, node: Node) -> set[str]:
        """Of {"given", "stored", "fixed"}; empty when some part of the way is not known"""
        at, here = self.KEY_AT.get(api), self.places[-1]
        try:
            if api.startswith("noble."):  # gcm(key, nonce).encrypt(data)
                made = node.child_by_field_name("function").child_by_field_name("object")
                if made is not None and made.type == "identifier":
                    made = next((v for d in walk(here.frame.node) if d.type == "variable_declarator"
                                 and text(d.child_by_field_name("name")) == text(made)
                                 and (v := d.child_by_field_name("value")) is not None), None)
                if made is not None and made.type == "call_expression":
                    node, at = made, 0
            arguments = self._listed(node.child_by_field_name("arguments"))
            if at is None or at >= len(arguments):
                return set()
            return self.follow(arguments[at], here, ())
        except Untraced:
            return set()

    def all(self, nodes: Iterable[Node], place: Place, path: tuple[str, ...]) -> set[str]:
        """Every one of them has to end; `null` and "" say that there is no key yet."""
        return set().union(*[self.follow(n, place, path) for n in nodes
                             if text(n) not in ("null", "undefined", '""', "''", "false")])

    def follow(self, node: Node | None, place: Place, path: tuple[str, ...]) -> set[str]:
        """`path`: the fields that are still to be taken from the value, `options.key` -> ("key",)"""
        self.left -= 1
        if node is None or self.left < 0:
            raise Untraced
        kind = node.type
        if kind in ("parenthesized_expression", "as_expression", "satisfies_expression",
                    "non_null_expression", "await_expression"):
            return self.follow(node.named_children[0], place, path)
        if kind in ("string", "number"):
            return {"fixed"}
        if kind == "template_string":
            return self.all([c.named_children[0] for c in node.named_children
                             if c.type == "template_substitution"], place, ()) | {"fixed"}
        if kind == "ternary_expression":
            return self.all([node.child_by_field_name("consequence"),
                             node.child_by_field_name("alternative")], place, path)
        if kind == "binary_expression" and text(node.child_by_field_name("operator")) in ("||", "??"):
            return self.all([node.child_by_field_name("left"), node.child_by_field_name("right")],
                            place, path)
        if kind in ("assignment_expression", "augmented_assignment_expression"):
            return self.follow(node.child_by_field_name("right"), place, path)
        if kind == "object" and path:
            return self._entry(node, place, path)
        if kind == "member_expression":
            return self._member(node, place, path)
        if kind == "subscript_expression":  # keys[0]
            return self.follow(node.child_by_field_name("object"), place, path)
        if kind == "identifier":
            return self._name(node, place, path)
        if kind == "call_expression":
            return self._call(node, place, path)
        if kind == "new_expression":
            made = self._listed(node.child_by_field_name("arguments"))
            if text(node.child_by_field_name("constructor")) in ("Uint8Array", "Buffer", "Map") and made:
                return self.follow(made[0], place, path)
        raise Untraced

    def _entry(self, node: Node, place: Place, path: tuple[str, ...]) -> set[str]:
        for entry in reversed(node.named_children):
            if entry.type == "spread_element":
                return self.follow(entry.named_children[0], place, path)
            name = entry.child_by_field_name("key") or entry
            if text(name).strip("'\"") == path[0]:
                if entry.type == "shorthand_property_identifier":
                    return self._named(text(entry), place, path[1:])
                return self.follow(entry.child_by_field_name("value"), place, path[1:])
        raise Untraced

    def _member(self, node: Node, place: Place, path: tuple[str, ...]) -> set[str]:
        owner, name = node.child_by_field_name("object"), text(node.child_by_field_name("property"))
        if text(owner) in ("process.env", "import.meta.env"):
            return {"stored"}
        if PER_SESSION.search(name):
            raise Untraced
        if owner.type == "this":
            return self._field(name, place, path)
        return self.follow(owner, place, (name, *path))

    def _call(self, node: Node, place: Place, path: tuple[str, ...]) -> set[str]:
        callee, given = callee_of(node), self._listed(node.child_by_field_name("arguments"))
        if is_await(node):
            return self.follow(given[-1], place, path)
        name = last_name(callee)
        owner = callee.child_by_field_name("object") if callee.type == "member_expression" else None
        if name in READ_BACK and not PER_SESSION.search(text(callee)):
            return {"stored"}
        followed = self._followed(callee, owner, name, place)
        if followed:
            try:
                return set().union(*[self._returned(c, given, place, path) for c in followed])
            except Untraced:
                if any(RANDOM.search(text(c.node)) for c in followed):
                    raise
        elif STRETCHES.search(name):
            return self._stretched(name, given, place)
        if name == "update" and owner is not None and given:  # createHmac("sha256", key).update(use)
            return self.all([owner, given[0]], place, ())
        if name in ("createHash", "createHmac", "createSecretKey", "from", "String") and given:
            return self.follow(given[1 if name == "createHmac" and len(given) > 1 else 0], place, path)
        if name == "get" and owner is not None:
            return self._ring(owner, place, path)
        if owner is not None and name in _KEEPS | {"digest", "map", "filter", "find", "padEnd",
                                                   "padStart"} - {"pop", "shift", "at", "split"}:
            return self.follow(owner, place, path)
        if name == "importKey" and len(given) > 1:
            return self.follow(given[1], place, path)
        named = [a for a in given if a.type not in ("string", "number", "array")]
        if len(named) <= 1 and given and ONE_KEY.search(name) and not RANDOM.search(name):
            return self.follow((named or given)[0], place, path)
        raise Untraced

    def _ring(self, table: Node, place: Place, path: tuple[str, ...]) -> set[str]:
        """`keys.get(id)`: what `keys.set(id, key)` put there, or the table that was handed over"""
        name, puts = text(table), []
        for node in walk(self._root(place.frame.node)):
            if node.type == "call_expression" and text(callee_of(node)) == f"{name}.set":
                given = self._listed(node.child_by_field_name("arguments"))
                puts.append((given[-1], self._function_of(node)))
        if len(puts) > 2:
            raise Untraced
        if puts:
            return set().union(*[self.follow(v, self._writer(f, place), path) for v, f in puts])
        return self.follow(table, place, path)

    def _stretched(self, name: str, given: tuple[Node, ...], place: Place) -> set[str]:
        """A password gives the same key again when its salt is the same. A salt that the caller
        gives may be new for every message."""
        if name in ("deriveKey", "deriveBits") and len(given) > 1 and given[0].type == "object":
            if re.search(r"DH|X25519|X448", text(given[0])):
                raise Untraced
            salt, secret = self._entry(given[0], place, ("salt",)), given[1]
        else:
            first = 1 if re.search("hkdf", name, re.IGNORECASE) else 0
            if len(given) < first + 2:
                raise Untraced
            secret, salt = given[first], self.follow(given[first + 1], place, ())
        if "given" in salt:
            raise Untraced
        return salt | self.follow(secret, place, ())

    def _followed(self, callee: Node, owner: Node | None, name: str, place: Place) -> list:
        """The functions of the project that a call can reach."""
        it, frame = self.it, place.frame
        if frame.scope is None:
            return []
        if owner is None:
            found = it.lookup(name, self.state, frame) if callee.type == "identifier" else None
        elif owner.type == "this":
            cid = frame.owner or self._class_of(frame)
            while cid is not None and name not in it.classes[cid].methods:
                cid = next((a[1] for a in it.classes[cid].parent if a[0] == "k"), None)
            if cid is None:
                return []
            info = it.classes[cid]
            return [Frame(info.module, info.methods[name], info.scope, frame.this, cid)]
        elif owner.type == "identifier":
            held_by = it.lookup(text(owner), self.state, frame)
            if not held_by or any(a[0] != "o" for a in held_by):
                return []
            found = it.get(held_by, name, self.state.copy())
        else:
            return []
        if not found or any(a[0] != "f" for a in found):
            return []
        made = [it.closures[a[1]] for a in found]
        return [Frame(c.module, c.node, c.scope, c.this, c.owner) for c in made]

    def _class_of(self, frame: Frame) -> int | None:
        """The class around an arrow function in one of its methods"""
        node = frame.node
        while node is not None and node.type != "class_body":
            node = node.parent
        return next((i for i, c in self.it.classes.items() if node is not None
                     and c.node.id == node.parent.id), None)

    def _returned(self, frame: Frame, given: tuple[Node, ...], place: Place,
                  path: tuple[str, ...]) -> set[str]:
        body = frame.node.child_by_field_name("body")
        if body is None:
            raise Untraced
        shown = [body] if body.type != "statement_block" else [
            r.named_children[0] for r in walk(body, into=False)
            if r.type == "return_statement" and r.named_children]
        if (frame.node.id, path) in self.open:
            return set()
        self.open.add((frame.node.id, path))
        try:
            ends = self.all(shown, Place(frame, given, place), path)
        finally:
            self.open.discard((frame.node.id, path))
        if not ends:
            raise Untraced
        return ends

    def _name(self, node: Node, place: Place, path: tuple[str, ...]) -> set[str]:
        return self._named(text(node), place, path)

    def _named(self, name: str, place: Place, path: tuple[str, ...]) -> set[str]:
        if PER_SESSION.search(name):
            raise Untraced
        around = place.frame.node
        while around is not None:
            if around.type in FUNCTIONS or around.parent is None:
                key = (around.id, name, path)
                if key in self.open:  # key = Buffer.from(key)
                    return set()
                self.open.add(key)
                try:
                    ends = self._bound(name, around, place, path)
                finally:
                    self.open.discard(key)
                if ends is not None:
                    return ends
            around = around.parent
        raise Untraced

    def _bound(self, name: str, around: Node, place: Place, path: tuple[str, ...]) -> set[str] | None:
        """What the function `around`, or the module, gives to a name; None when it has no such name."""
        module = around.parent is None
        found, values = False, []
        for node in walk(around, into=module):
            if node.type == "variable_declarator" and (
                    not module or self._function_of(node) is None):
                taken = self._taken(node.child_by_field_name("name"), name)
                if taken is not None:
                    found = True
                    value = node.child_by_field_name("value")
                    if value is not None:
                        values.append((value, (*taken, *path), place))
        at = None
        if not module:
            for index, parameter in enumerate(parameters(around)):
                taken = self._taken(parameter, name)
                if taken is not None:
                    at, found = (index, parameter, taken), True
        if not found:
            return None
        written = {}
        for node in walk(around):
            if node.type in ("assignment_expression", "augmented_assignment_expression") \
                    and text(node.child_by_field_name("left")) == name:
                right = node.child_by_field_name("right")
                if text(right) not in ("null", "undefined"):
                    written[text(right)] = (right, self._function_of(node))
        ends: set[str] = set()
        if module and len(written) + len(values) > 1 and not all(
                text(v) in ("null", "undefined") for v, *_ in values):
            raise Untraced
        for value, rest, where in values:
            ends |= self.all([value], where, rest)
        for right, function in written.values():
            where = place
            if module or function is not None and function.id != place.frame.node.id:
                where = self._writer(function, place)
            ends |= self.all([right], where, path)
        if at is not None:
            ends |= self._parameter(*at, around, place, path)
        if not ends:
            raise Untraced
        return ends

    @staticmethod
    def _function_of(node: Node) -> Node | None:
        node = node.parent
        while node is not None and node.type not in FUNCTIONS:
            node = node.parent
        return node

    def _writer(self, function: Node | None, place: Place) -> Place:
        """The function that sets a variable or a field that others read, with the calls of it."""
        frame = place.frame
        if function is None:
            return Place(Frame(frame.module, self._root(frame.node), frame.scope, frame.this,
                               frame.owner), known=False)
        name, made = function_name(function), "call_expression"
        if name == "constructor":
            around = function.parent.parent
            name, made = text(around.child_by_field_name("name")), "new_expression"
        inner = Frame(frame.module, function, frame.scope, frame.this, frame.owner)
        if not name:
            return Place(inner, known=False)
        calls = []
        for path, module in self.it.program.modules.items():
            if self.it.is_test(path) or not re.search(rf"(?<![\w$]){re.escape(name)}\s*\(", module.text):
                continue
            for node in walk(module.root):
                if node.type == made and last_name(node.child_by_field_name(
                        "constructor") if made == "new_expression" else callee_of(node)) == name:
                    calls.append((self._listed(node.child_by_field_name("arguments")),
                                  self._around(node, module, frame)))
        if len(calls) > 4:
            return Place(inner, known=False)
        return Place(inner, calls=tuple(calls))

    def _around(self, node: Node, module: Module, frame: Frame) -> Place:
        """The place of a call that no run went through: its function is taken to be called from
        outside, unless the project calls it as well."""
        function = self._function_of(node) or module.root
        scope = next((c.scope for c in self.it.closures.values() if c.module is module),
                     frame.scope if module is frame.module else None)
        name = function_name(function) if function.type in FUNCTIONS else ""
        called = name and re.search(rf"(?<!function )(?<![\w$]){re.escape(name)}\s*\("
                                    r"(?![^()]*\)[^;(){}]*\{)", module.text)
        return Place(Frame(module, function, scope, UNKNOWN), known=not called)

    @staticmethod
    def _root(node: Node) -> Node:
        while node.parent is not None:
            node = node.parent
        return node

    def _taken(self, pattern: Node | None, name: str) -> tuple[str, ...] | None:
        """Where a pattern takes a name from: `{ a: { key } }` -> ("a", "key")"""
        if pattern is None:
            return None
        if pattern.type in ("identifier", "shorthand_property_identifier_pattern"):
            if text(pattern) != name:
                return None
            return () if pattern.type == "identifier" else (name,)
        if pattern.type in ("required_parameter", "optional_parameter"):
            return self._taken(pattern.child_by_field_name("pattern"), name)
        if pattern.type in ("assignment_pattern", "object_assignment_pattern"):
            return self._taken(pattern.child_by_field_name("left"), name)
        if pattern.type == "object_pattern":
            for child in pattern.named_children:
                inner = child.child_by_field_name("value") if child.type == "pair_pattern" else child
                taken = self._taken(inner, name)
                if taken is not None:
                    return (text(child.child_by_field_name("key")), *taken) \
                        if child.type == "pair_pattern" else taken
        elif name in pattern_names(pattern):
            raise Untraced  # an element of a list
        return None

    def _parameter(self, index: int, parameter: Node, taken: tuple[str, ...], around: Node,
                   place: Place, path: tuple[str, ...]) -> set[str]:
        if around.id != place.frame.node.id:  # of a function around this one
            place = next((p for p in reversed(self.places) if p.frame.node.id == around.id), None)
            if place is None:  # it made this function for a caller
                return self._from_outside(around)
        if not place.known:
            raise Untraced
        if place.calls:
            return set().union(*[self._parameter(index, parameter, taken, around, Place(
                place.frame, given, caller), path) for given, caller in place.calls])
        if place.arguments is None:
            return self._from_outside(around)
        if index < len(place.arguments):
            if any(a.type == "spread_element" for a in place.arguments[:index + 1]):
                raise Untraced
            return self.all([place.arguments[index]], place.caller, (*taken, *path))
        default = parameter.child_by_field_name("right") or parameter.child_by_field_name("value")
        return self.follow(default, place, (*taken, *path))

    @staticmethod
    def _from_outside(function: Node) -> set[str]:
        """`(function (key) { ... })(await newKey())` is called where it stands, and by nobody else."""
        node, called = function, function.parent
        while called is not None and called.type in ("parenthesized_expression", "member_expression"):
            node, called = called, called.parent
        if called is not None and called.type == "call_expression" \
                and called.child_by_field_name("function").id == node.id:
            raise Untraced
        return {"given"}

    def _field(self, name: str, place: Place, path: tuple[str, ...]) -> set[str]:
        """`this.key`, set at one place of the class"""
        body = place.frame.node
        while body is not None and body.type != "class_body":
            body = body.parent
        label = text(body.parent.child_by_field_name("name")) if body is not None else ""
        if body is None or PER_SESSION.search(f"{label} {name}"):
            raise Untraced
        key = (body.id, "this." + name, path)
        if key in self.open:
            return set()
        written: dict[str, tuple[Node, Node | None]] = {}
        for node in walk(body):
            left = value = None
            if node.type in ("assignment_expression", "augmented_assignment_expression"):
                left, value = node.child_by_field_name("left"), node.child_by_field_name("right")
                left = left if text(left) == f"this.{name}" else None
            elif node.type in ("field_definition", "public_field_definition") and node.parent.id == body.id:
                left = node.child_by_field_name("property") or node.child_by_field_name("name")
                left, value = left if text(left) == name else None, node.child_by_field_name("value")
            if left is not None and value is not None and text(value) not in ("null", "undefined"):
                written[text(value)] = (value, self._function_of(node))
        if len(written) > 1:
            raise Untraced
        for value, function in written.values():
            self.open.add(key)
            try:
                return self.follow(value, self._writer(function, place), path)
            finally:
                self.open.discard(key)
        made = next((n for n in body.named_children if n.type == "method_definition"
                     and text(n.child_by_field_name("name")) == "constructor"), None)
        for index, parameter in enumerate(parameters(made) if made is not None else ()):
            # constructor(private readonly key: Buffer)
            if re.match(r"(?:private|protected|public|readonly)\b", text(parameter)) \
                    and name in pattern_names(parameter):
                return self._parameter(index, parameter, (), made, self._writer(made, place), path)
        raise Untraced


class Library:
    def __init__(self, report: object) -> None:
        self.report = report
        self.named_in: set[tuple[int, str]] = set()
        self.verifies = False
        self.decodes: list[tuple] = []
        self.key_values: set[object] = set()  # fixed strings that reached a sink
        self.settings: list[tuple] = []
        self.leaving: list[tuple] = []  # keys that are returned, stored or written to a file

    # ------------------------------------------------------------------ names of libraries
    def package(self, name: str) -> Value:
        name = name.removeprefix("node:")
        if name in PACKAGES:
            path = PACKAGES[name]
        elif name.startswith("crypto-js/"):
            short = name.split("/")[-1].removesuffix(".js")
            tail = _SHORT.get(short, short.upper() if re.match(r"aes|sha|md5|rc4|des", short)
                              else short)
            if short.startswith("hmac-"):
                tail = "Hmac" + short[5:].upper()
            path = f"#cryptojs.{tail}".rstrip(".")
        elif name.startswith("jose/"):
            path = "#jose"
        elif name.startswith("uuid/"):
            path = "#uuid.v4"
        elif name.startswith("nanoid/"):
            path = "#insecure" if "non-secure" in name else "#nanoid"
        elif name.startswith(("@noble/hashes/", "@noble/ciphers/")):
            path = "#noble"
        elif re.fullmatch(r"@stablelib/x?chacha20poly1305", name):
            path = "#stablelib"
        else:
            path = "#other." + re.sub(r"[^\w@/-]", "_", name)
        return frozenset({("m", path)})

    def member(self, path: str, name: str) -> Value:
        if name in ("default", "__esModule"):
            return frozenset({("m", path)})
        if path == "":
            return frozenset({("m", GLOBALS.get(name, name))})
        if path in GLOBALS:
            path = GLOBALS[path]
        if path == "process.env":
            return held(f"env:{name}")
        if path == "crypto" and name in ("webcrypto", "crypto"):
            return frozenset({("m", "crypto")})
        if path == "crypto.constants" or path.count(".") > 5:
            return UNKNOWN
        return frozenset({("m", f"{path}.{name}")})

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def buffer(it: Interpreter, state: State, content: Value, length: int | None = None) -> Value:
        fields = {REST: content}
        if length is not None:
            fields["length"] = const(length)
        return it.new("Buf", state, fields)

    @staticmethod
    def zeros(it: Interpreter, state: State, length: int | None) -> Value:
        fields = {REST: DATA, "blank": const(True)}
        if length is not None:
            fields["length"] = const(length)
        return it.new("Buf", state, fields)

    @staticmethod
    def option(it: Interpreter, value: Value | None, name: str, state: State) -> Value | None:
        """`options.name` when the options object is known, else None."""
        for atom in value or ():
            obj = state.get(atom[1]) if atom[0] == "o" else None
            if obj is not None and obj.cls == "{}" and name in obj.fields:
                return obj.fields[name]
        return None

    @staticmethod
    def strings(value: Value | None) -> list[str]:
        return sorted(a[1] for a in value or () if a[0] == "c" and isinstance(a[1], str))

    @staticmethod
    def numbers(value: Value | None) -> list[int]:
        return [a[1] for a in value or () if a[0] == "c" and isinstance(a[1], int | float)
                and not isinstance(a[1], bool)]

    @staticmethod
    def arg(args: list[Value], index: int) -> Value:
        return args[index] if len(args) > index else NULL

    def kinds(self, value: Value, state: State) -> set[str]:
        """data, prng, time, strong, once (made once per process), env, file, held, unknown"""
        names = {"d": "data", "s": "strong", "u": "unknown"}
        out = set()
        for atom in origins(value, state):
            if atom[0] == "w":
                out.add(atom[1])
            elif atom[0] == "e":
                kind = atom[1].split(":")[0]
                out.add(kind if kind in ("env", "once", "file") else "held")
            else:
                out.add(names[atom[0]])
        return out

    def lifetime(self, value: Value, state: State) -> str:
        kinds = self.kinds(value, state)
        if "unknown" in kinds or not kinds:
            return "given"
        if kinds == {"data"}:
            return "fixed"
        if kinds == {"strong"}:
            return "fresh"
        return "held" if kinds & {"env", "once", "held", "data", "file"} else "given"

    @staticmethod
    def filled(value: Value, state: State) -> Value:
        """Drops null, undefined, "" and buffers without a byte."""
        def empty(atom: Atom) -> bool:
            if atom in (("c", None), ("c", ""), ("c", False)):
                return True
            obj = state.get(atom[1]) if atom[0] == "o" else None
            return obj is not None and obj.cls in ("Buf", "[]") \
                and obj.fields.get("length") == const(0)
        return frozenset(a for a in value if not empty(a))

    @staticmethod
    def blank(value: Value, state: State) -> bool:
        """Only zero bytes: HKDF's default salt goes into HMAC as such a key."""
        return bool(value) and all(a[0] == "o" and (o := state.get(a[1])) is not None
                                   and "blank" in o.fields for a in value)

    def secret(self, it: Interpreter, value: Value, reason: str, api: str, node: Node,
               state: State, frame: Frame, does: str, **extra: object) -> dict | None:
        """A key, a password or a MAC secret arrives at an operation."""
        value = self.filled(value, state)
        texts = self.strings(value)
        if not value or any(PUBLIC.search(t) for t in texts):
            return None
        kinds = self.kinds(value, state)
        if does == "encrypt" and "data" not in kinds:
            self.from_password(it, value, api, node, state, frame)
        if does == "sign" and "hmac" in api.lower():
            if DRBG.search(text(frame.node)):
                return None
            named = texts + [t for o in it.objects(value, state)
                             for t in self.strings(o.fields.get("text"))]
            if any(LABEL.search(t) for t in named) \
                    or NAMES_A_THING.search(frame.name or "") \
                    or any(DERIVES.search(f.name or "") for f in it.frames):
                return None
        facts = None
        if "data" in kinds:
            facts = {"does": [does]}
            if "env" in kinds:
                facts["value"] = "environment_default"
            elif texts and all(PLACEHOLDER.match(t) for t in texts):
                facts["value"] = "template"
            self.key_values.update(texts)
            facts = self.report(it, "KN001", f"{reason}_CONSTANT", api, node, frame, facts,
                                partial=bool(kinds - {"data"}), **extra)
        for source in ("prng", "time"):
            if source in kinds:
                self.report(it, "KN002", f"{reason}_FROM_{source.upper()}", api, node, frame,
                            {"does": [does], "name": reason.lower()},
                            partial=bool(kinds - {source}))
        return facts

    def nonce(self, it: Interpreter, value: Value, key: Value, mode: str, api: str, node: Node,
              state: State, frame: Frame, what: str = "IV") -> dict | None:
        """The IV or nonce of an encryption."""
        value = self.filled(value, state)
        if not value:
            return None
        kinds = self.kinds(value, state)
        if mode == "CBC" and kinds == {"data"} and any(
                ONE_BLOCK.search(f.name or "") for f in it.frames[-2:]):
            return None  # the block cipher itself, made from CBC with a zero IV
        facts = {"does": ["encrypt"], "key": self.lifetime(key, state), "mode": mode}
        if facts["key"] == "fresh" and kinds & {"once"}:
            return None
        found = None
        if "data" in kinds:
            found = self.report(it, "KN003", f"{what}_CONSTANT", api, node, frame, facts,
                                partial=bool(kinds - {"data"}))
        elif kinds == {"env"} or kinds == {"once"} and it.in_function:
            reason = "FROM_CONFIGURATION" if kinds == {"env"} else "MADE_ONCE_PER_PROCESS"
            found = self.report(it, "KN003", f"{what}_{reason}", api, node, frame, facts,
                                partial=True)
        elif facts["key"] != "fresh" and self._from_key(value, key, node, frame):
            found = self.report(it, "KN003", f"{what}_DERIVED_FROM_KEY", api, node, frame, facts)
        elif "held" in kinds <= {"held", "unknown"} and mode not in ("CBC", "ECB"):
            self._counted(it, value, key, facts, api, node, state, frame)
        for source in ("prng", "time"):
            if source in kinds:
                self.report(it, "KN002", f"{what}_FROM_{source.upper()}", api, node, frame,
                            {"does": ["encrypt"], "name": what.lower()},
                            partial=bool(kinds - {source}))
        return found

    def _counted(self, it: Interpreter, value: Value, key: Value, facts: dict, api: str, node: Node,
                 state: State, frame: Frame) -> None:
        """KN036: the nonce is a number that starts over with the process, the key does not.

        TLS, SSH and Noise count from zero too, correctly: their key is new in each session. So the
        key must come from a file or the environment, or, when the counter belongs to the module,
        from outside of it."""
        names = {a[1] for a in origins(value, state) if a[0] == "e"}  # the rest may come from the caller
        makers = [frame.node, *[w.function for n in names
                                for w in it.memory.writes.get(n.split(":")[1], ()) if w.function]]
        if not names or not all(it.is_counter(n) for n in names) \
                or any(CLOCK.search(DATED.sub("", text(f))) for f in makers):
            return
        origin = self.kinds(key, state)
        stored = origin & {"env", "file"}  # a mix of parts would not be: `combine` keeps the best
        shared = all(n.startswith("var:") for n in names)
        ends = {"stored"} if stored else set()
        if not ends and origin and (origin <= {"unknown", "held"} or origin == {"data"}):
            ends = KeyRoute(it, state).ends(api, node)
            if origin == {"data"}:  # a password in the code with a new salt has no end
                shown = api in KeyRoute.KEY_AT or api.startswith("noble.")
                ends = {"stored"} if ends or not shown else set()
        if "stored" in ends or shared and "given" in ends:
            self.report(it, "KN036", "NONCE_COUNTER_NOT_PERSISTED", api, node, frame, facts,
                        partial="unknown" in self.kinds(value, state),
                        counter=", ".join(sorted(n.split(":")[1] for n in names)),
                        counter_scope="process" if shared else "object",
                        key_origin="given" if "given" in ends else "stored")

    def _from_key(self, value: Value, key: Value, node: Node, frame: Frame) -> bool:
        """`createCipheriv(alg, key, key.slice(0, 16))`: the same IV for as long as the key lives."""
        arguments = node.child_by_field_name("arguments")
        shown = [c for c in arguments.named_children if c.type != "comment"] \
            if arguments is not None else []
        nonce, secret = shown[2:3], shown[1:2]
        if len(shown) == 3 and shown[2].type == "object":  # crypto-js: { iv, mode }
            nonce = [c.child_by_field_name("value") or c for c in shown[2].named_children
                     if c.type in ("pair", "shorthand_property_identifier")
                     and text(c.child_by_field_name("key") or c) == "iv"]
        if not nonce or not secret:
            return False
        first, cut = self._made_of(nonce[0], frame)
        return cut and len(first) == 1 and first <= self._made_of(secret[0], frame)[0]

    def _made_of(self, node: Node, frame: Frame) -> tuple[set[str], bool]:
        """The variables that an expression goes back to in this function, and whether it takes
        only a part of one of them."""
        from .program import walk
        found: set[str] = set()
        todo, cut, seen = [node], False, set()
        while todo and len(seen) < 40:
            item = todo.pop()
            kind = item.type
            if item.id in seen:
                continue
            seen.add(item.id)
            if kind == "call_expression":
                callee = item.child_by_field_name("function")
                name = text(callee).split(".")[-1]
                cut = cut or name in ("slice", "substr", "substring", "subarray")
                if re.search(r"random|nonce|\biv", text(callee), re.IGNORECASE):
                    return {"?"}, False
                root = callee
                while root is not None and root.type in ("member_expression", "call_expression"):
                    root = root.child_by_field_name("object") or root.child_by_field_name("function")
                plain = name in ("from", "parse", "alloc", "createHash", "encode", "String")
                if callee.type == "member_expression" and not plain:
                    todo.append(callee.child_by_field_name("object"))
                elif not plain:
                    return {"?"}, False
                arguments = item.child_by_field_name("arguments")
                if name in ("from", "parse", "update", "encode", "String") and arguments is not None:
                    todo += arguments.named_children[:1]
            elif kind == "member_expression":
                found.add(text(item))
            elif kind in ("identifier", "shorthand_property_identifier"):
                name = text(item)
                made = next((d.child_by_field_name("value") for d in walk(frame.node, into=False)
                             if d.type == "variable_declarator"
                             and text(d.child_by_field_name("name")) == name), None)
                if made is None:
                    found.add(name)
                else:
                    todo.append(made)
            elif kind in ("new_expression", "await_expression", "parenthesized_expression",
                          "as_expression", "arguments"):
                inner = item.child_by_field_name("arguments")
                todo += inner.named_children[:1] if inner is not None else item.named_children[:1]
            elif kind not in ("string", "number", "template_string"):
                return {"?"}, False
        return found, cut

    def salt(self, it: Interpreter, salt: Value, rounds: Value | None, api: str, node: Node,
             state: State, frame: Frame) -> None:
        salt = self.filled(salt, state)
        kinds = self.kinds(salt, state) if salt else set()
        self.from_password(it, salt, api, node, state, frame)
        if "data" in kinds and not (  # BIP-39 sets both the salt and the count
                self.numbers(rounds) == [2048] and "mnemonic" in text(frame.node).lower()):
            self.report(it, "KN033", "SALT_CONSTANT", api, node, frame, {"does": ["derive"]},
                        partial=bool(kinds - {"data"}))
        counts = self.numbers(rounds)
        if any(a[0] == "u" for a in rounds or ()):  # `let rounds = 0`, read from the server later
            counts = [n for n in counts if n > 0]
        low = [n for n in counts if n < MIN_ITERATIONS]
        if low:
            self.report(it, "KN033", "ITERATIONS_TOO_LOW", api, node, frame, {"does": ["derive"]},
                        iterations=min(low))

    def algorithm(self, it: Interpreter, names: list[str], api: str, node: Node, frame: Frame,
                  does: str) -> str:
        """Reports a broken cipher or ECB; returns the mode."""
        mode = ""
        for name in names:
            low = name.lower()
            mode = "CHACHA20" if "chacha" in low else next(
                (p.upper() for p in reversed(low.split("-")) if re.fullmatch(
                    r"ecb|cbc|ctr|gcm|cfb\d*|ofb|ccm|ocb|siv|wrap|xts", p)), "CBC")
            facts = {"does": [does], "mode": mode}
            if OLD_CIPHERS.match(low):
                self.report(it, "KN031", "BROKEN_CIPHER", api, node, frame, facts, algorithm=name)
            if mode == "ECB" and not re.match(r"rc4", low) \
                    and not ONE_BLOCK.search(frame.name or ""):
                self.report(it, "KN013", "ECB_MODE", api, node, frame, facts, algorithm=name)
        return mode

    def hashed(self, it: Interpreter, names: list[str], api: str, node: Node, frame: Frame) -> None:
        for name in names:
            if name.lower() in BROKEN_HASHES:
                self.report(it, "KN032", "BROKEN_HASH", api, node, frame, {"does": ["hash"]},
                            algorithm=name)

    def password_hash(self, it: Interpreter, names: list[str], argument: Node | None, api: str,
                      node: Node, state: State, frame: Frame) -> None:
        """`createHash("sha256").update(password)` kept as the password's hash."""
        if argument is None or not names or not all(n.lower() in FAST_HASHES for n in names):
            return
        from .program import walk
        named = [text(n) for n in walk(argument) if n.type in ("identifier", "property_identifier")]
        if any(words(n) and words(n)[-1] in ("password", "passwd", "pwd") for n in named) \
                and re.search(r"passw|pwd|login|user|auth|hash", frame.name, re.IGNORECASE) \
                and not re.search(r"key|deriv|encrypt|decrypt|cipher|proof|scram|digest|prehash",
                                  frame.name, re.IGNORECASE):
            self.report(it, "KN033", "PASSWORD_FAST_HASH", api, node, frame, {"does": ["hash"]},
                        algorithm=names[0])

    @staticmethod
    def only_password(argument: Node | None) -> bool:
        """`password`, `Buffer.from(password)`, `encoder.encode(opts.password)`: nothing mixed in."""
        from .program import walk
        if argument is None or any(n.type in ("binary_expression", "template_substitution", "array",
                                              "spread_element") for n in walk(argument)):
            return False
        while argument.type == "call_expression":
            given = argument.child_by_field_name("arguments").named_children
            if not given:
                return False
            argument = given[0]
        last = words(text(argument).split(".")[-1])[-1:]
        return argument.type in ("identifier", "member_expression") and last in PASSWORDS

    def from_password(self, it: Interpreter, value: Value, api: str, node: Node, state: State,
                      frame: Frame) -> None:
        """The key, or the salt, is one fast hash of the password: equal passwords, equal keys."""
        if any("password" in o.fields for o in it.objects(value, state)):
            self.report(it, "KN033", "KEY_FROM_PASSWORD_WITHOUT_SALT", api, node, frame,
                        {"does": ["derive"]})

    def carry(self, it: Interpreter, source: Value, made: Value, state: State) -> Value:
        """`hash(password).slice(0, 32)` is still a hash of the password."""
        if not any("password" in o.fields for o in it.objects(source, state)):
            return made
        if not it.objects(made, state):
            made = self.buffer(it, state, made)
        for atom in made:
            if atom[0] == "o":
                state.writable(atom[1]).fields["password"] = const(True)
        return made

    def finish(self, it: Interpreter, args: list[Value], result: Value, state: State,
               node: Node) -> Value:
        """Hands the result to a Node callback `(err, result)` when there is one."""
        if args and any(a[0] == "f" for a in args[-1]):
            it.callback(args[-1], [NULL, result], state, node)
        return result

    # ------------------------------------------------------------------ names given to values
    def named(self, it: Interpreter, name: str, value: Value, node: Node, state: State,
              frame: Frame, returned: bool = False) -> None:
        """`const resetToken = Math.random()...`, `jwtSecret: process.env.X || "dev"`"""
        if not name or not value or any(a[0] in "fkm" for a in value):
            return
        parts = meaning(name)
        kind = secret_name(name)
        first = next((c for c in node.named_children if c.type != "comment"), None)
        names_it = returned and first is not None and words(text(first))[-1:] in (("id",), ("ids",))
        if (returned or node.type == "pair") and not names_it \
                and self.handed_out(it, name, value, node, frame):
            kind = kind or "key"
        if not kind and parts[-1:] == ("state",) and node.type != "pair" \
                and LOGIN.search(frame.module.text):
            kind = "state"
        if not kind and parts[-1:] in (("key",), ("seed",)) and value and all(
                o.cls == "Buf" for o in it.objects(value, state)) and it.objects(value, state) \
                and self.kinds(value, state) == {"prng"}:
            kind = "key"  # 32 bytes of Math.random(); a list key is a string
        if not kind and tuple(parts[-2:]) not in CONFIG_LAST:
            return
        source = node if returned and node.type != "return_statement" else \
            next((c for c in node.named_children if c.type != "comment"), None) \
            if returned else node.child_by_field_name("value") or node.child_by_field_name("right")
        if kind:
            kinds = self.kinds(value, state)
            weak = "prng" if "prng" in kinds else "time" if "time" in kinds else ""
            if weak == "time" and kind in ("nonce", "csrf", "salt"):
                weak = ""  # a counter for a request is meant to follow the clock
            fallback = source is not None and source.type == "binary_expression" and text(
                source.child_by_field_name("operator")) in ("||", "??")  # opts.token || random()
            if weak and (fallback or not kinds & {"unknown", "strong"}):
                key = (frame.node.id, weak)
                plain = source is not None and source.type in (
                    "identifier", "shorthand_property_identifier", "member_expression")
                called = source is not None and source.type == "call_expression" and secret_name(
                    text(source.child_by_field_name("function")).split(".")[-1])
                if not (key in self.named_in and (plain or returned)) and not called:
                    self.named_in.add(key)
                    self.report(it, "KN002", f"SECURITY_VALUE_FROM_{weak.upper()}",
                                "Math.random" if weak == "prng" else "Date.now", node, frame,
                                {"name": name, **({"used": "telemetry"} if self._tracks(
                                    parts, frame) else {})}, partial=len(kinds) > 1)
        if tuple(parts[-2:]) in CONFIG_LAST or parts[-1:] == ("secret",):
            texts = self.strings(value)
            kinds = self.kinds(value, state)
            fallback = bool(kinds & {"env"}) and bool(texts)
            known = tuple(parts[-2:]) in CONFIG_LAST
            literal = bool(texts) and kinds == {"data"} and all(
                len(t) >= 8 and not re.search(r"[\s/{(]", t) and re.search(r"[a-z]", t)
                and not (known and set(parts[-2:]) <= set(words(t)))
                and (known or len(t) >= 12 and re.search(r"\d", t)) for t in texts)
            if any(PUBLIC.search(t) for t in texts) or not any(texts) \
                    or NOT_REAL & set(parts):
                return
            if node.type == "variable_declarator" and re.search(
                    rf"\.(?:get|set|has|delete)(?:Item)?\(\s*{re.escape(name)}\b", frame.module.text):
                return  # the name of the entry that holds the secret
            if in_test_data(node):
                return
            started = [p for p, _ in it.sites] + [it.frames[0].module.path]
            if (fallback or literal) and not any(it.is_test(p) for p in started):
                self.settings.append((it, frame, node, name, tuple(texts), fallback))

    def flush(self) -> None:
        """Reports made once the whole project was read."""
        said: dict[tuple, dict] = {}
        # the line that spells the secret first, then the places it is passed on to
        for it, frame, node, name, texts, fallback in sorted(self.settings, key=lambda s: (
                s[0].is_test(s[1].module.path), not any(t in text(s[2]) for t in s[4]), not s[5],
                s[1].module.path, s[2].start_byte)):
            if self.key_values & set(texts):
                continue
            place = f"{frame.module.path}:{node.start_point[0] + 1}"
            if texts in said:
                own, facts = said[texts]
                if place != own and place not in (others := facts.setdefault("passed_to", [])):
                    others.append(place)
                continue
            said[texts] = place, self.report(it, "KN006", "SECRET_KEY", name, node, frame, {
                "value": "environment_default" if fallback else "template" if all(
                    PLACEHOLDER.match(t) for t in texts) else "literal",
                "name": name, "used": "settings" if fallback else ""})
        if not self.verifies:
            for it, frame, node, api in self.decodes:
                self.report(it, "KN035", "TOKEN_SIGNATURE_NOT_VERIFIED", api, node, frame,
                            {"does": ["verify"]})

    # ------------------------------------------------------------------ what leaves our sight
    def leaves(self, it: Interpreter, value: Value, state: State) -> None:
        for obj in it.objects(value, state):
            if obj.cls == "Decipher":
                obj.fields["escaped"] = const(True)

    @staticmethod
    def _tracks(parts: tuple[str, ...], frame: Frame) -> bool:
        """`sessionId` in client-logger.js groups log lines; nobody logs in with it."""
        return parts[-1:] == ("id",) and TRACKING.search(
            f"{frame.module.path.rsplit('/', 1)[-1]} {frame.name}") is not None

    def handed_out(self, it: Interpreter, name: str, value: Value, node: Node, frame: Frame) -> bool:
        if not key_name(name, frame.module.text) or it.is_test(it.frames[0].module.path):
            return False
        self.leaving.append((frame, node, name, value))
        return True

    def _left(self, it: Interpreter, state: State) -> None:
        """A key that nobody uses here, but that is the same every time it is handed out."""
        for frame, node, name, value in self.leaving:
            kept = self.filled(value, state)
            kinds = self.kinds(kept, state) if kept else set()
            texts = [a for a in kept if a[0] == "c"]  # bytes or text made of them, not a flag
            if kinds == {"data"} and len(texts) < len(kept) and all(
                    isinstance(a[1], str) for a in texts):
                self.report(it, "KN001", "KEY_CONSTANT", name, node, frame, {"does": ["leaves"]})
            elif kinds == {"prng"} and name == "file":
                self.report(it, "KN002", "SECURITY_VALUE_FROM_PRNG", "Math.random", node, frame,
                            {"name": "key"})
        self.leaving = []

    def settle(self, it: Interpreter, state: State) -> None:
        """At the end of a run: authenticated decryption that was never finished."""
        self._left(it, state)
        waiting = [(k, o) for k, o in state.heap.items() if isinstance(o, Obj)
                   and o.cls == "Decipher" and "updated" in o.fields
                   and not {"final", "escaped"} & o.fields.keys()]
        if not waiting:
            return
        kept = {a for o in state.heap.values() if o.cls != "scope" for v in o.fields.values()
                if isinstance(v, frozenset) for a in v}
        for key, obj in waiting:
            frame, node = obj.fields["site"]
            if ("o", key) not in kept and not re.search(r"\.final\b|\bpipe", text(frame.node)):
                self.report(it, "KN005", "TAG_NEVER_CHECKED", "crypto.createDecipheriv", node, frame,
                            {"does": ["decrypt"], "mode": obj.fields["mode"]})

    # ------------------------------------------------------------------ calls by path
    def call(self, it: Interpreter, path: str, args: list[Value], node: Node, state: State,
             frame: Frame) -> Value:
        head, _, name = path.rpartition(".")
        root = path.split(".")[0]
        handler = getattr(self, "_" + root.strip("#"), None) if root in (
            "crypto", "#cryptojs", "#jwt", "#jose", "#forge", "#nacl", "#sodium", "#jwtsimple",
            "#session", "#cookiesession", "#cookieparser", "#expressjwt", "#passportjwt",
            "#nestjwt", "#aesjs", "#noble", "Buffer", "Object", "Array", "Promise", "Uint8Array", "util") else None
        if handler:
            result = handler(it, path.partition(".")[2], args, node, state, frame)
            if result is not None:
                return result
        elif path == "Math.random":
            return PRNG
        elif path in _TIME_CALLS:
            return TIME
        elif root == "Math" or path in ("Number", "parseInt", "parseFloat", "BigInt", "String",
                                        "Number.parseInt", "btoa", "atob", "encodeURIComponent",
                                        "unescape", "escape", "Boolean", "decodeURIComponent"):
            if path == "String" and args and concrete(args[0]) is not None:
                return frozenset(("c", str(a[1])) for a in args[0])
            return derive(args, state) if args else UNKNOWN
        elif path == "String.fromCharCode":
            return derive(args, state) if args else UNKNOWN
        elif root in ("#uuid", "#nanoid") and name in ("v4", "nanoid", "#nanoid", "#uuid", "") or path == "#nanoid":
            return STRONG
        elif path == "#uuid.v1":
            return UNKNOWN
        elif root == "#insecure":
            return PRNG
        elif path == "JSON.stringify":
            shown = self.arg(args, 0)
            return it.new("Json", state, {"value": shown}) if it.objects(shown, state) else UNKNOWN
        elif path == "JSON.parse":
            texts = it.objects(self.arg(args, 0), state)
            if texts and all(o.cls in ("Json", "{}") for o in texts):  # "{}": read from a file
                return join(*[o.fields["value"] if o.cls == "Json" else self.arg(args, 0)
                              for o in texts])
            return UNKNOWN
        elif path == "Symbol":
            return UNKNOWN
        elif FILES.match(path) and name in FILE_WRITERS | FILE_READERS:
            return self._file(it, name, args, node, state, frame)
        elif name in ("setTimeout", "setImmediate", "queueMicrotask", "nextTick", "setInterval"):
            it.callback(self.arg(args, 0), [], state, node)
            return UNKNOWN
        elif head.startswith("#other.") and name in ("randomBytes",):
            return self.buffer(it, state, STRONG)
        return it.unfollowed(args, state, node)

    def construct(self, it: Interpreter, path: str, args: list[Value], node: Node, state: State,
                  frame: Frame) -> Value:
        if path in ("Map", "WeakMap") and self.arg(args, 0) == NULL:
            return it.hold(it.new("Map", state), node, table=True)
        if path == "Date":
            return TIME if not args else derive(args[:1], state)
        if re.fullmatch(r"(?:Uint8|Uint16|Uint32|Uint8Clamped|Int8|Int32)?Array(?:Buffer)?", path) \
                or path in ("Buffer", "SharedArrayBuffer"):
            if path == "Array":
                return it.new("[]", state, dict(enumerate(args)) if len(args) > 1 else {REST: NULL})
            return self._sized(it, args, state, node)
        if path == "DataView":
            return self.arg(args, 0)
        if path in ("TextEncoder", "TextDecoder", "util.TextEncoder", "util.TextDecoder"):
            return it.new("Encoder", state)
        if path == "Promise":
            resolved: list[Value] = []
            done = it.new("Resolver", state, {REST: UNKNOWN})
            it.callback(self.arg(args, 0), [done], state, node)
            for obj in it.objects(done, state):
                resolved.append(obj.fields[REST])
            return join(*resolved) if resolved else UNKNOWN
        if path in ("#stablelib.ChaCha20Poly1305", "#stablelib.XChaCha20Poly1305"):
            return it.new("Stable", state, {"name": path[11:], "key": self.arg(args, 0)})
        if path == "#jose.SignJWT" or path == "#jose.UnsecuredJWT":
            if path.endswith("UnsecuredJWT"):
                self.report(it, "KN035", "TOKEN_WITHOUT_SIGNATURE", "jose.UnsecuredJWT", node, frame,
                            {"does": ["sign"]})
            return it.new("Signer", state, {"api": "jose.SignJWT (jwt)"})
        if path == "#passportjwt.Strategy":
            self.verifies = True
            found = self.option(it, self.arg(args, 0), "secretOrKey", state)
            if found is not None:
                self.secret(it, found, "SECRET", "passport-jwt.Strategy", node, state, frame,
                            "verify")
            for value in args[1:]:
                it.callback(value, [], state, node)
            return UNKNOWN
        if path.startswith("#aesjs.ModeOfOperation."):
            mode = path.split(".")[-1].upper()
            return it.new("AesJs", state, {"mode": mode, "key": self.arg(args, 0),
                                           "iv": self.arg(args, 1)})
        if path == "#aesjs.Counter":
            return self.buffer(it, state, DATA) if self.numbers(self.arg(args, 0)) \
                else self.arg(args, 0)
        if path == "#cryptojs.lib.WordArray.init":
            return self.buffer(it, state, derive(args[:1], state)) if args else UNKNOWN
        return it.unfollowed(args, state, node)

    def _is_size(self, node: Node) -> bool:
        """The argument is named or computed like a size; `b.slice(0, b.length)` is content."""
        arguments = node.child_by_field_name("arguments")
        first = next((a for a in arguments.named_children if a.type != "comment"), None) \
            if arguments is not None else None
        while first is not None and first.type in ("await_expression", "parenthesized_expression"):
            first = first.named_children[-1]
        if first is not None and first.type == "call_expression" and not re.match(
                r"Math\.|Number|parseInt|\w*(?:[lL]en|[sS]ize)", text(
                    first.child_by_field_name("function")).split("(")[0].replace("this.", "")):
            return False
        return SIZE.search(self._shown(node, 0)) is not None

    def _sized(self, it: Interpreter, args: list[Value], state: State, node: Node) -> Value:
        """`new Uint8Array(16)`, `new Uint8Array([1, 2])`, `new Uint8Array(ivLength)`"""
        first = self.arg(args, 0)
        if self.numbers(first) and len(first) == 1:
            return self.zeros(it, state, int(self.numbers(first)[0]))
        if first == NULL:
            return self.zeros(it, state, None if args else 0)
        if any(a[0] in "wse" for a in first):
            return self.zeros(it, state, None)  # a size, not the content
        objects = it.objects(self.filled(first, state), state) or it.objects(first, state)
        if not objects:
            # an unknown size gives zeros, an unknown array gives unknown bytes
            sized = first == DATA or self.numbers(first) or self._is_size(node)
            return self.zeros(it, state, None) if sized else UNKNOWN
        size = objects[0].fields.get("length")
        value = self.buffer(it, state, derive([self.filled(first, state) or first], state))
        if objects[0].cls == "Buf" and len(first) == 1:
            made = state.writable(next(iter(value))[1])
            made.fields.update({k: v for k, v in objects[0].fields.items() if k == "blank"})
            made.fields["view"] = first
        if size is not None and len(objects) == 1:
            state.writable(next(iter(value))[1]).fields["length"] = size
        return self.carry(it, first, value, state)

    # ------------------------------------------------------------------ plain JavaScript
    def _Buffer(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
                frame: Frame) -> Value | None:
        first = self.arg(args, 0)
        if name in ("alloc", "allocUnsafe", "allocUnsafeSlow"):
            size = self.numbers(first)
            count = int(size[0]) if len(size) == 1 else None
            if len(args) < 2 or self.numbers(args[1]) == [0]:
                return self.zeros(it, state, count)
            return self.buffer(it, state, derive(args[1:2], state), count)
        if name in ("from", ""):
            known = self.strings(first)
            size = None
            if len(known) == 1 and len(first) == 1:
                encoding = (self.strings(self.arg(args, 1)) or ["utf8"])[0].lower()
                size = {"hex": len(known[0]) // 2, "base64": len(known[0].rstrip("=")) * 3 // 4,
                        "base64url": len(known[0]) * 3 // 4}.get(encoding,
                                                                 len(known[0].encode()))
            elif it.objects(first, state):
                return self._sized(it, args, state, node)
            if name == "" and self.numbers(first):
                return self._sized(it, args, state, node)
            value = self.filled(first, state)
            made = self.buffer(it, state, derive([value], state) if value else DATA, size)
            return self._noted(made, known, state)
        if name == "concat":
            parts = it.objects(first, state)
            if len(parts) != 1 or parts[0].cls != "[]":
                return UNKNOWN
            items = [v for k, v in parts[0].fields.items() if k not in NOTES]
            return self.buffer(it, state, derive(items, state)) if items else UNKNOWN
        return UNKNOWN

    def _Uint8Array(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
                    frame: Frame) -> Value | None:
        if name in ("from", "of"):
            return self._Array(it, name, args, node, state, frame)
        return self._sized(it, args, state, node) if name == "" else None

    def _Object(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
                frame: Frame) -> Value | None:
        first = self.arg(args, 0)
        if name in ("freeze", "seal", "create", "preventExtensions"):
            return first if name != "create" else it.new("{}", state, {REST: UNKNOWN})
        if name == "assign":
            for value in args[1:]:
                for key, item in it.spread(value, state).items():
                    for obj in it.objects(first, state, write=True):
                        obj.fields[key] = item
            return first
        if name == "values":
            return it.new("[]", state, {REST: join(*it.spread(first, state).values(), UNKNOWN)})
        if name == "defineProperty" and len(args) > 2:
            key = self.strings(args[1])
            value = self.option(it, args[2], "value", state)
            getter = self.option(it, args[2], "get", state)
            if value is None and getter is not None:
                value = it.callback(getter, [], state, node)
            if len(key) == 1 and value is not None and key[0] != "__esModule":
                it.put(first, key[0], value, state)
            return first
        return UNKNOWN if name in ("keys", "entries", "fromEntries") else None

    def _Array(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
               frame: Frame) -> Value | None:
        if name in ("from", "of"):
            source = self.arg(args, 0)
            if len(args) > 1:
                item = it.item(source, None, state) if it.objects(source, state) else UNKNOWN
                result = it.callback(args[1], [item, UNKNOWN], state, node)
                return it.new("[]", state, {REST: result})
            found = it.objects(source, state)
            if found and found[0].cls in ("Buf", "[]"):
                return source
            return it.new("[]", state, {REST: derive([source], state)})
        if name == "":
            return it.new("[]", state, dict(enumerate(args)) if len(args) > 1 else {REST: NULL})
        return UNKNOWN if name == "isArray" else None

    def _Promise(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
                 frame: Frame) -> Value | None:
        return self.arg(args, 0) if name in ("resolve", "all", "race", "any") else None

    def _util(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
              frame: Frame) -> Value | None:
        return self.arg(args, 0) if name in ("promisify", "deprecate", "callbackify") else None

    # ------------------------------------------------------------------ methods
    def method(self, it: Interpreter, atom: Atom, name: str, args: list[Value], node: Node,
               state: State, frame: Frame) -> Value | None:
        value = frozenset({atom})
        obj = state.get(atom[1]) if atom[0] == "o" else None
        if name == "then" and not (obj is not None and "then" in obj.fields):
            results = [it.callback(a, [value], state, node) for a in args[:1]]
            for other in args[1:]:
                it.callback(other, [UNKNOWN], state, node)
            return join(*results) if results else UNKNOWN
        if name in ("catch", "finally") and atom[0] != "m":
            result = it.callback(self.arg(args, 0), [UNKNOWN], state, node)
            return value if name == "finally" else join(value, result)
        if obj is not None:
            handler = getattr(self, f"_on_{obj.cls.lower().strip('[]{}') or 'plain'}", None) \
                if isinstance(obj.cls, str) else None
            if handler:
                made = handler(it, atom, obj, name, args, node, state, frame)
                return self.carry(it, value, made, state) if obj.cls == "Buf" and made \
                    and name in _KEEPS else made
            return None
        if atom[0] in "cdwse":
            return self._scalar(it, value, name, args, node, state)
        return UNKNOWN if atom[0] == "u" and not args else None

    def _scalar(self, it: Interpreter, value: Value, name: str, args: list[Value], node: Node,
                state: State) -> Value | None:
        if name == "copy":  # bytes.copy(target): the target holds them now
            for target in self.arg(args, 0):
                if target[0] == "o":
                    it.fill(target, value, state, whole=False)
            return UNKNOWN
        known = concrete(value)
        if name == "split" and any(STORED_HASH.match(t) for t in self.strings(value)):
            return UNKNOWN  # a stored hash to compare with, its salt is not one that is chosen here
        if known and isinstance(known[0], str):
            word = known[0]
            plain = {"toLowerCase": word.lower, "toUpperCase": word.upper, "trim": word.strip,
                     "toString": lambda: word, "normalize": lambda: word}.get(name)
            if plain and not (name == "toString" and args):
                return const(plain())
            if name == "concat":
                return it.concat([value, *args], state)
            if name in ("startsWith", "endsWith", "includes") and len(args) == 1:
                other = concrete(args[0])
                if other and len(other) == 1 and isinstance(other[0], str):
                    return const({"startsWith": word.startswith, "endsWith": word.endswith,
                                  "includes": word.__contains__}[name](other[0]))
        if known and known[0] is None:
            return UNKNOWN
        if name in _PICKS:
            return it._chosen(value, self.arg(args, 0), state)
        if name == "split":
            return it.new("[]", state, {REST: derive([value], state)})
        if name in _KEEPS:
            return derive([value], state)
        if name == "replace" and args:
            replaced = join(derive([value], state), it.callback(
                args[-1], [], state, node)) if any(a[0] == "f" for a in args[-1]) else value
            # "xxxx".replace(/x/g, () => random): the digits come from the function
            kinds = self.kinds(replaced, state)
            return PRNG if kinds == {"data", "prng"} else derive([replaced], state)
        if name in _MIXES:
            return derive([value, *args], state)
        return None

    def _on_encoder(self, it: Interpreter, atom: Atom, obj: Obj, name: str, args: list[Value],
                    node: Node, state: State, frame: Frame) -> Value | None:
        first = self.arg(args, 0)
        if it.objects(first, state):
            return first
        known = self.strings(first)
        made = self.buffer(it, state, derive([first], state),
                           len(known[0].encode()) if len(first) == len(known) == 1 else None)
        return self._noted(made, known, state)

    @staticmethod
    def _noted(made: Value, known: list[str], state: State) -> Value:
        """Keeps the text that a buffer was made from, to tell a label from a key."""
        if len(known) == 1:
            state.writable(next(iter(made))[1]).fields["text"] = const(known[0])
        return made

    def _on_resolver(self, it: Interpreter, *_: object) -> Value | None:
        return None

    def _on_plain(self, it: Interpreter, atom: Atom, obj: Obj, name: str, args: list[Value],
                  node: Node, state: State, frame: Frame) -> Value | None:
        """Methods of arrays; `{}` objects have only the ones their code gives them."""
        value = frozenset({atom})
        if obj.cls != "[]":
            return UNKNOWN if name in ("hasOwnProperty", "toString") else None
        items = [v for k, v in obj.fields.items() if k not in NOTES]
        every = join(*items) if items else UNKNOWN
        each = it.elements(obj)
        if name in ("map", "flatMap"):
            return it.new("[]", state, dict(enumerate(
                it.callback(self.arg(args, 0), [v, UNKNOWN], state, node, certain=True) for v in each)))
        if name in ("forEach", "some", "every", "find", "findIndex"):
            for v in each:
                it.callback(self.arg(args, 0), [v, UNKNOWN], state, node, certain=True)
            return every if name == "find" else UNKNOWN
        if name in ("filter", "slice", "reverse", "sort", "flat"):
            it.callback(self.arg(args, 0), [every, every], state, node)
            return value
        if name == "reduce":
            total = self.arg(args, 1) if len(args) > 1 else every
            for v in each:
                total = it.callback(self.arg(args, 0), [total, v, UNKNOWN], state, node,
                                    certain=True)
            return total
        if name == "join":
            return derive(items, state) if items else UNKNOWN
        if name in ("push", "unshift"):
            for item in args:
                it.append(atom, item, state)
            return UNKNOWN
        if name == "fill":
            state.writable(atom[1]).fields = {REST: self.arg(args, 0)}
            return value
        if name == "concat":
            more = [it.item(a, None, state) if it.objects(a, state) else a for a in args]
            return it.new("[]", state, {("*", i): v for i, v in enumerate([*each, *more])})
        if name in ("pop", "shift", "at"):
            return every
        return UNKNOWN if name in ("includes", "indexOf", "keys", "entries", "values") else None

    def _varying(self, value: Value) -> Value:
        return UNKNOWN if DATA <= value or self.numbers(value) else value

    def _on_buf(self, it: Interpreter, atom: Atom, obj: Obj, name: str, args: list[Value],
                node: Node, state: State, frame: Frame) -> Value | None:
        value = frozenset({atom})
        number = re.match(r"(set|write)(?:Big)?(?:U?[Ii]nt|Float|Double)", name)
        if number:  # a counter or a length, unless the code spells the number
            at = 1 if number[1] == "set" else 0
            literal = re.fullmatch(r"-?\d[\dA-Fa-fx_]*n?", self._shown(node, at))
            it.fill(atom, DATA if literal else self._varying(self.arg(args, at)), state, False)
            return value
        if name == "fill" and self.arg(args, 0) == const(0):
            if "blank" not in obj.fields:  # wiped after use, or bytes that are not followed
                it.fill(atom, UNKNOWN, state)
            return value
        if name in ("write", "fill", "set", "copy") or name.startswith("write"):
            if name == "copy":
                for target in self.arg(args, 0):
                    if target[0] == "o":
                        it.fill(target, derive([value], state), state, whole=False)
                return UNKNOWN
            it.fill(atom, derive(args[:1], state) if args else UNKNOWN, state,
                    name == "fill" and len(args) == 1)  # fill(pad, start) leaves the rest
            return value
        if name in ("slice", "subarray"):
            ends = [self.numbers(a) for a in args[:2]]
            if not args or obj.fields.get("length") == const(0):
                return value
            part = self.buffer(it, state, derive([value], state))
            fields = state.writable(next(iter(part))[1]).fields
            if len(ends) == 2 and all(len(e) == 1 for e in ends) and min(e[0] for e in ends) >= 0:
                fields["length"] = const(int(ends[1][0] - ends[0][0]))
            if "blank" in obj.fields:
                fields["blank"] = const(True)
            fields["view"] = value  # writing to the part changes the whole
            return part
        if name in ("map", "forEach"):
            result = it.callback(self.arg(args, 0), [derive([value], state)], state, node,
                                 certain=True)
            return it.new("[]", state, {REST: result})
        if name == "reduce":
            return it.callback(self.arg(args, 0), [self.arg(args, 1), derive([value], state)],
                               state, node)
        if name in ("equals", "compare", "includes", "indexOf"):
            return UNKNOWN
        if name in _MIXES:
            return self.buffer(it, state, derive([value, *args], state))
        return derive([value], state)

    # ------------------------------------------------------------------ node:crypto and WebCrypto
    def _crypto(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
                frame: Frame) -> Value | None:
        a = [self.arg(args, i) for i in range(6)]
        api = f"crypto.{name}"
        if name.startswith("subtle."):
            return self._subtle(it, name[7:], args, node, state, frame)
        if name in ("randomBytes", "randomFillSync", "randomFill", "getRandomValues",
                    "pseudoRandomBytes"):
            size = self.numbers(a[0])
            if name in ("randomBytes", "pseudoRandomBytes"):
                made = self.buffer(it, state, STRONG, int(size[0]) if len(size) == 1 else None)
                return self.finish(it, args, made, state, node)
            for atom in a[0]:
                if atom[0] == "o":
                    it.fill(atom, STRONG, state)
            return self.finish(it, args, a[0], state, node)
        if name in ("randomUUID", "randomInt"):
            return self.finish(it, args, STRONG, state, node)
        if name in ("createCipheriv", "createDecipheriv"):
            does = "encrypt" if name == "createCipheriv" else "decrypt"
            names = self.strings(a[0])
            if self.filled(a[2], state) and len(names) > 1:  # with an IV it is one of the others
                names = [n for n in names if not re.search(r"-ecb$", n, re.IGNORECASE)] or names
            mode = self.algorithm(it, names, api, node, frame, does)
            if not names:  # `aes-${bits}-ecb`
                seen = re.search(r"-(ecb|cbc|ctr|gcm|cfb|ofb|ccm|wrap)\b", self._shown(node, 0))
                mode = seen[1].upper() if seen else ""
            facts = [self.secret(it, a[1], "KEY", api, node, state, frame, does,
                                 algorithm=names[0] if names else None)]
            if does == "encrypt" and mode not in ("ECB", "WRAP", "SIV"):
                what = "NONCE" if mode in ("GCM", "CTR", "CCM", "OCB", "CHACHA20") else "IV"
                facts.append(self.nonce(it, a[2], a[1], mode or "unknown", api, node, state, frame,
                                        what))
                self._length(it, a[2], mode, api, node, state, frame)
            sealed = mode in ("GCM", "OCB") or any("poly1305" in n.lower() for n in names)
            # authTagLength 4 or 8: a forgery is guessed with probability 2^-32 or 2^-64
            sizes = self.numbers(self.option(it, a[3], "authTagLength", state))
            if mode == "GCM" and sizes and all(0 < n < 12 for n in sizes):
                self.report(it, "KN005", "GCM_TAG_TOO_SHORT", api, node, frame,
                            {"does": [does], "tag_bytes": min(sizes)})
            cls = "Decipher" if does == "decrypt" and sealed else "Cipher"
            return it.new(cls, state, {"facts": [f for f in facts if f is not None], "mode": mode,
                                       "site": (frame, node)})
        if name in ("createCipher", "createDecipher"):
            does = "encrypt" if name == "createCipher" else "decrypt"
            self.algorithm(it, self.strings(a[0]), api, node, frame, does)
            if does == "encrypt":
                self.report(it, "KN033", "KEY_FROM_PASSWORD_WITHOUT_SALT", api, node, frame,
                            {"does": [does]})
            facts = self.secret(it, a[1], "PASSWORD", api, node, state, frame, does)
            return it.new("Cipher", state, {"facts": [facts] if facts else []})
        if name == "createHmac":
            derives = self.blank(a[1], state) and any(
                ZERO_IS_FINE.search(text(f.node)) for f in it.frames[-2:])
            facts = None if derives else self.secret(
                it, a[1], "KEY", api, node, state, frame, "sign")
            return it.new("Mac", state, {"facts": [facts] if facts else []})
        if name in ("createHash", "hash"):
            names = self.strings(a[0])
            self.hashed(it, names, api, node, frame)
            if name == "hash":
                return derive([a[1]], state)
            return it.new("Hash", state, {"names": names, "parts": []})
        if name in ("pbkdf2", "pbkdf2Sync"):
            self.salt(it, a[1], a[2], api, node, state, frame)
            return self._derived(it, a[0], a[3], "PASSWORD", api, node, state, frame, args, a[1])
        if name in ("argon2", "argon2Sync"):  # (algorithm, { message, nonce, tagLength }, done)
            secret, salt, size = (self.option(it, a[1], k, state) or UNKNOWN
                                  for k in ("message", "nonce", "tagLength"))
            self.salt(it, salt, None, api, node, state, frame)
            return self._derived(it, secret, size, "PASSWORD", api, node, state, frame, args, salt)
        if name in ("scrypt", "scryptSync"):
            self.salt(it, a[1], None, api, node, state, frame)
            return self._derived(it, a[0], a[2], "PASSWORD", api, node, state, frame, args, a[1])
        if name in ("hkdf", "hkdfSync"):
            return self._derived(it, a[1], a[4], "KEY_MATERIAL", api, node, state, frame, args,
                                 a[2])
        if name in ("generateKeyPair", "generateKeyPairSync"):
            self._pair(it, self.strings(a[0]), self.option(it, a[1], "modulusLength", state),
                       self.option(it, a[1], "namedCurve", state), api, node, frame)
            keys = it.new("{}", state, {"publicKey": UNKNOWN, "privateKey": STRONG})
            if args and any(x[0] == "f" for x in args[-1]):
                it.callback(args[-1], [NULL, UNKNOWN, STRONG], state, node)
            return keys
        if name in ("generateKey", "generateKeySync"):
            return self.finish(it, args, STRONG, state, node)
        if name in ("createDiffieHellman", "getDiffieHellman", "createDiffieHellmanGroup"):
            small = [n for n in self.numbers(a[0]) if n < 2048]
            groups = SMALL_GROUPS & set(self.strings(a[0]))
            if small or groups:
                self.report(it, "KN034", "KEY_TOO_SHORT", api, node, frame, {"does": ["exchange"]},
                            key_bits=min(small) if small else None,
                            algorithm=min(groups) if groups else "DH")
            return UNKNOWN
        if name in ("createSign", "createVerify", "sign", "verify"):
            self.hashed(it, self.strings(a[0]), api, node, frame)
            if name == "sign":
                self._private(it, a[2], api, node, state, frame)
            return it.new("Sign", state) if name.startswith("create") else UNKNOWN
        if name in ("createPrivateKey", "createSecretKey"):
            inner = self.option(it, a[0], "key", state)
            if name == "createPrivateKey":
                self._private(it, a[0], api, node, state, frame)
                return UNKNOWN
            return a[0] if inner is None else inner
        if name in ("privateDecrypt", "privateEncrypt"):
            self._private(it, a[0], api, node, state, frame)
            return UNKNOWN
        return UNKNOWN if name in ("timingSafeEqual", "getHashes", "getCiphers", "createECDH",
                                   "createPublicKey", "publicEncrypt", "publicDecrypt") else None

    @staticmethod
    def _shown(node: Node, index: int) -> str:
        """The text of one argument of a call."""
        arguments = node.child_by_field_name("arguments")
        shown = [c for c in arguments.named_children if c.type != "comment"] \
            if arguments is not None else []
        return text(shown[index]) if len(shown) > index else ""

    def _length(self, it: Interpreter, value: Value, mode: str, api: str, node: Node, state: State,
                frame: Frame) -> None:
        """GCM takes any length; one below 12 bytes repeats or is guessed sooner."""
        for obj in it.objects(value, state):
            size = self.numbers(obj.fields.get("length"))
            if mode in ("GCM", "CHACHA20") and len(size) == 1 and 0 < size[0] < 12:
                self.report(it, "KN008", "NONCE_LENGTH", api, node, frame, {"does": ["encrypt"]},
                            observed_length=size[0], required_length=12)

    def _derived(self, it: Interpreter, secret: Value, size: Value, reason: str, api: str,
                 node: Node, state: State, frame: Frame, args: list[Value],
                 salt: Value = UNKNOWN) -> Value:
        """A derived key is as hard to know as what it was made from; the salt is no secret."""
        self.secret(it, secret, reason, api, node, state, frame, "derive")
        value = self.filled(secret, state)
        content = self._fresh(derive([value], state) if value else UNKNOWN, salt, state)
        length = self.numbers(size)
        return self.finish(it, args, self.buffer(
            it, state, content, int(length[0]) if len(length) == 1 else None), state, node)

    def _fresh(self, content: Value, salt: Value, state: State) -> Value:
        """A new salt makes a new key each time, whatever the password is."""
        new = self.kinds(salt, state) == {"strong"} and self.kinds(content, state) <= {
            "unknown", "held", "env", "file"}
        return STRONG if new else content

    def _private(self, it: Interpreter, value: Value, api: str, node: Node, state: State,
                 frame: Frame) -> None:
        inner = self.option(it, value, "key", state)
        value = value if inner is None else inner
        if it.objects(value, state) and all(o.cls == "{}" for o in it.objects(value, state)):
            return
        self.secret(it, value, "PRIVATE_KEY", api, node, state, frame, "sign")

    def _pair(self, it: Interpreter, kinds: list[str], bits: Value | None, curve: Value | None,
              api: str, node: Node, frame: Frame) -> None:
        small = [n for n in self.numbers(bits) if n < 2048]
        if small:
            self.report(it, "KN034", "KEY_TOO_SHORT", api, node, frame, {"does": ["generate"]},
                        key_bits=min(small), algorithm=(kinds or ["RSA"])[0].upper())
        for name in self.strings(curve):
            if SMALL_CURVES.match(name):
                self.report(it, "KN034", "KEY_TOO_SHORT", api, node, frame,
                            {"does": ["generate"]}, algorithm=name)

    def _subtle(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
                frame: Frame) -> Value | None:
        a = [self.arg(args, i) for i in range(6)]
        api = f"crypto.subtle.{name}"

        def algorithm(value: Value) -> list[str]:
            return self.strings(self.option(it, value, "name", state)) or self.strings(value)

        if name == "importKey":
            names = [n.upper() for n in algorithm(a[2])]
            uses = {u for o in it.objects(a[4], state) for v in o.fields.values()
                    for u in self.strings(v)}
            kinds = self.strings(a[0])
            if self.blank(a[1], state) and names[:1] in (["HMAC"], ["HKDF"]):
                return UNKNOWN
            if not uses and self._shown(node, 4).replace(" ", "") == "[]":
                return it.new("CryptoKey", state, {"content": UNKNOWN})  # a public key
            if kinds in (["spki"], ["jwk"]) or uses == {"verify"} and kinds != ["raw"]:
                return UNKNOWN
            kdf = names and names[0] in ("PBKDF2", "HKDF")
            does = "derive" if kdf else "encrypt" if uses & ENCRYPTING else "sign" \
                if "sign" in uses else "decrypt" if "decrypt" in uses else "verify" if "verify" in uses else "derive"
            label = api + (" (HMAC)" if names[:1] == ["HMAC"] else " (PBKDF2)" if kdf else "")
            self.secret(it, a[1], "PASSWORD" if kdf else "KEY", label, node, state, frame, does)
            return it.new("CryptoKey", state, {"content": a[1]})
        if name in ("encrypt", "decrypt"):
            names = algorithm(a[0])
            mode = next((n.split("-")[-1].upper() for n in names), "")
            facts = None
            if name == "encrypt":
                value = self.option(it, a[0], "iv", state) or self.option(
                    it, a[0], "counter", state)
                key = join(*[o.fields.get("content", UNKNOWN) for o in it.objects(a[1], state)
                             if o.cls == "CryptoKey"] or [a[1]])
                if value is not None:
                    facts = self.nonce(it, value, key, mode, api, node, state, frame,
                                       "NONCE" if mode in ("GCM", "CTR") else "IV")
                    self._length(it, value, mode, api, node, state, frame)
                self._input([facts] if facts else [], a[2], state)
            return UNKNOWN
        if name in ("deriveKey", "deriveBits"):
            if [n.upper() for n in algorithm(a[0])] == ["PBKDF2"]:
                self.salt(it, self.option(it, a[0], "salt", state) or NULL,
                          self.option(it, a[0], "iterations", state), api, node, state, frame)
            content = join(*[o.fields.get("content", UNKNOWN) for o in it.objects(a[1], state)
                             if o.cls == "CryptoKey"] or [UNKNOWN])
            content = self._fresh(derive([content], state),
                                  self.option(it, a[0], "salt", state) or NULL, state)
            if name == "deriveBits":
                return self.buffer(it, state, derive([content], state))
            return it.new("CryptoKey", state, {"content": derive([content], state)})
        if name == "digest":
            self.hashed(it, algorithm(a[0]), api, node, frame)
            made = self.buffer(it, state, derive([a[1]], state))
            shown = node.child_by_field_name("arguments").named_children
            if len(shown) == 2 and self.only_password(shown[1]):
                state.writable(next(iter(made))[1]).fields["password"] = const(True)
            return made
        if name == "generateKey":
            self._pair(it, algorithm(a[0]), self.option(it, a[0], "modulusLength", state), None,
                       api, node, frame)
            return it.new("CryptoKey", state, {"content": STRONG, "privateKey": STRONG,
                                               "publicKey": UNKNOWN})
        return UNKNOWN

    def _input(self, facts: list[dict], value: Value, state: State) -> None:
        """Remembers whether everything that a cipher was given is written in the code."""
        fixed = self.kinds(value, state) == {"data"}
        for item in facts:
            item["_fixed"] = item.get("_fixed", True) and fixed

    def _on_cryptokey(self, it: Interpreter, atom: Atom, obj: Obj, name: str, args: list[Value],
                      node: Node, state: State, frame: Frame) -> Value | None:
        return obj.fields.get("content", UNKNOWN) if name == "export" else UNKNOWN

    def _on_cipher(self, it: Interpreter, atom: Atom, obj: Obj, name: str, args: list[Value],
                   node: Node, state: State, frame: Frame) -> Value | None:
        if name == "update":
            self._input(obj.fields.get("facts", []), self.arg(args, 0), state)
        else:
            for value in args:
                it.callback(value, [], state, node)
            if name in ("pipe", "end", "write", "on"):
                self._input(obj.fields.get("facts", []), UNKNOWN, state)
        return frozenset({atom}) if name in ("setAutoPadding", "setAAD", "on", "once") else UNKNOWN

    def _on_decipher(self, it: Interpreter, atom: Atom, obj: Obj, name: str, args: list[Value],
                     node: Node, state: State, frame: Frame) -> Value | None:
        box = state.writable(atom[1])
        mark = {"update": "updated", "final": "final", "setAuthTag": "tag", "setAAD": "aad",
                "setAutoPadding": "aad"}.get(name, "escaped")
        box.fields[mark] = const(True)
        if name in ("setAuthTag", "setAAD", "setAutoPadding"):
            return frozenset({atom})
        return UNKNOWN

    def _on_hash(self, it: Interpreter, atom: Atom, obj: Obj, name: str, args: list[Value],
                 node: Node, state: State, frame: Frame) -> Value | None:
        if name == "update":
            box = state.writable(atom[1])
            box.fields["parts"] = [*box.fields["parts"], self.arg(args, 0)][-6:]
            arguments = node.child_by_field_name("arguments")
            first = arguments.named_children[0] if arguments is not None \
                and arguments.named_children else None
            self.password_hash(it, obj.fields["names"], first, "crypto.createHash", node, state,
                               frame)
            box.fields["password"] = const(self.only_password(first))
            return frozenset({atom})
        if name == "digest":
            parts = obj.fields["parts"]
            made = self.buffer(it, state, derive(parts, state)) if parts else UNKNOWN
            if len(parts) == 1 and obj.fields.get("password") == const(True) and all(
                    n.lower() in FAST_HASHES for n in obj.fields["names"]) and obj.fields["names"]:
                state.writable(next(iter(made))[1]).fields["password"] = const(True)
            return made
        return frozenset({atom}) if name == "copy" else UNKNOWN

    def _on_mac(self, it: Interpreter, atom: Atom, obj: Obj, name: str, args: list[Value],
                node: Node, state: State, frame: Frame) -> Value | None:
        if name == "update":
            self._input(obj.fields.get("facts", []), self.arg(args, 0), state)
            return frozenset({atom})
        return UNKNOWN

    def _on_sign(self, it: Interpreter, atom: Atom, obj: Obj, name: str, args: list[Value],
                 node: Node, state: State, frame: Frame) -> Value | None:
        if name == "sign" and args:
            self._private(it, args[0], "crypto.Sign.sign", node, state, frame)
        return frozenset({atom}) if name == "update" else UNKNOWN

    def _on_signer(self, it: Interpreter, atom: Atom, obj: Obj, name: str, args: list[Value],
                   node: Node, state: State, frame: Frame) -> Value | None:
        if name == "sign" and args:
            self.secret(it, args[0], "SECRET", obj.fields["api"], node, state, frame, "sign")
            return UNKNOWN
        return frozenset({atom})

    # ------------------------------------------------------------------ crypto-js
    def _cryptojs(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
                  frame: Frame) -> Value | None:
        a = [self.arg(args, i) for i in range(3)]
        api = f"CryptoJS.{name}"
        parts = name.split(".")
        if parts[0] == "enc":
            if parts[-1] == "parse":
                known = self.strings(a[0])
                size = None
                if len(a[0]) == len(known) == 1:
                    size = len(known[0]) // 2 if "Hex" in name else len(known[0].encode())
                return self.buffer(it, state, derive([a[0]], state), size)
            return derive([a[0]], state)
        if name == "lib.WordArray.random":
            return self.buffer(it, state, STRONG)
        if name == "lib.WordArray.create":
            return self.buffer(it, state, derive([a[0]], state) if a[0] != NULL else DATA)
        if len(parts) == 2 and parts[1] in ("encrypt", "decrypt"):
            does = parts[1]
            if parts[0] in ("DES", "TripleDES", "RC4", "RC4Drop", "Blowfish", "Rabbit"):
                self.report(it, "KN031", "BROKEN_CIPHER", api, node, frame, {"does": [does]},
                            algorithm=parts[0])
            modes = {x[1].split(".")[-1] for x in self.option(it, a[2], "mode", state) or ()
                     if x[0] == "m"}
            mode = next(iter(modes)) if len(modes) == 1 else "CBC"
            if modes == {"ECB"}:
                self.report(it, "KN013", "ECB_MODE", api, node, frame,
                            {"does": [does], "mode": "ECB"}, algorithm=parts[0])
            facts = [self.secret(it, a[1], "KEY", api, node, state, frame, does)]
            value = self.option(it, a[2], "iv", state)
            passphrase = self.strings(a[1]) and not it.objects(a[1], state)
            if does == "encrypt" and value is not None and mode != "ECB" and not passphrase:
                facts.append(self.nonce(it, value, a[1], mode, api, node, state, frame))
            self._input([f for f in facts if f], a[0], state)
            return UNKNOWN
        if name in ("MD5", "SHA1"):
            self.hashed(it, [name], api, node, frame)
        if name in ("MD5", "SHA1", "SHA256", "SHA512", "SHA224", "SHA384", "SHA3"):
            arguments = node.child_by_field_name("arguments")
            first = arguments.named_children[0] if arguments is not None \
                and arguments.named_children else None
            self.password_hash(it, [name], first, api, node, state, frame)
            return self.buffer(it, state, derive([a[0]], state))
        if name.startswith("Hmac"):
            facts = self.secret(it, a[1], "KEY", api, node, state, frame, "sign")
            self._input([facts] if facts else [], a[0], state)
            return UNKNOWN
        if name in ("PBKDF2", "EvpKDF"):
            self.salt(it, a[1], self.option(it, a[2], "iterations", state), api, node, state, frame)
            return self._derived(it, a[0], NULL, "PASSWORD", api, node, state, frame, [])
        return None

    # ------------------------------------------------------------------ tokens
    def _unsigned(self, it: Interpreter, options: Value, name: str, state: State) -> bool:
        value = self.option(it, options, name, state)
        found = self.strings(value)
        for obj in it.objects(value or frozenset(), state):
            found += [s for v in obj.fields.values() if isinstance(v, frozenset)
                      for s in self.strings(v)]
        return any(s.lower() == "none" for s in found)

    def _confused(self, it: Interpreter, options: Value, state: State) -> bool:
        """An HMAC algorithm allowed next to a public-key one (algorithm confusion)."""
        value = self.option(it, options, "algorithms", state)
        found = self.strings(value)
        for obj in it.objects(value or frozenset(), state):
            found += [s for v in obj.fields.values() if isinstance(v, frozenset)
                      for s in self.strings(v)]
        names = {s.upper() for s in found}
        return any(n.startswith("HS") for n in names) and \
            any(n[:2] in ("RS", "ES", "PS", "ED") for n in names)

    def _jwt(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
             frame: Frame) -> Value | None:
        a = [self.arg(args, i) for i in range(4)]
        api = f"jwt.{name} (jsonwebtoken)"
        if name in ("sign", "verify"):
            self.verifies = self.verifies or name == "verify"
            if self._unsigned(it, a[2], "algorithm" if name == "sign" else "algorithms", state):
                self.report(it, "KN035", "TOKEN_WITHOUT_SIGNATURE", api, node, frame,
                            {"does": [name]})
            elif name == "verify" and self._confused(it, a[2], state):
                self.report(it, "KN035", "TOKEN_ALGORITHM_CONFUSION", api, node, frame,
                            {"does": [name]})
            key = self.option(it, a[1], "key", state) or a[1]
            if not (it.objects(key, state) and key == a[1]
                    and all(o.cls == "{}" for o in it.objects(key, state))):
                self.secret(it, key, "SECRET", api, node, state, frame, name)
            if any(x[0] == "f" for x in a[1]):  # looks the key up
                found = it.callback(a[1], [], state, node)
                self.secret(it, found, "SECRET", api, node, state, frame, name)
            for value in args[2:]:
                it.callback(value, [NULL], state, node)
            return UNKNOWN
        if name == "decode":
            self._decoded(it, node, frame, api)
            return UNKNOWN
        return None

    def _decoded(self, it: Interpreter, node: Node, frame: Frame, api: str) -> None:
        """Reading a token without checking it matters where the token comes from a caller."""
        near = text(frame.node)[:20_000]
        if re.search(r"\b(?:req|request|ctx|headers?|cookies?)\b\s*(?:\.|\[|,|\))", near) \
                and re.search(r"authorization|cookies?|headers?|bearer|token", near, re.IGNORECASE):
            self.decodes.append((it, frame, node, api))

    def _jwtsimple(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
                   frame: Frame) -> Value | None:
        does = {"encode": "sign", "decode": "verify"}.get(name)
        if does is None:
            return None
        api = f"jwt.{name} (jwt-simple)"
        if does == "verify" and any(x == ("c", True) for x in self.arg(args, 2)):
            self.decodes.append((it, frame, node, api))
            return UNKNOWN
        self.verifies = self.verifies or does == "verify"
        self.secret(it, self.arg(args, 1), "SECRET", api, node, state, frame, does)
        return UNKNOWN

    def _jose(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
              frame: Frame) -> Value | None:
        key = self.arg(args, 1)
        if name in ("jwtVerify", "compactVerify", "flattenedVerify"):
            self.verifies = True
            self.secret(it, key, "SECRET", f"jose.{name} (jwt)", node, state, frame, "verify")
            it.callback(key, [], state, node)
        elif name in ("jwtDecrypt", "compactDecrypt"):
            self.verifies = True
            self.secret(it, key, "KEY", f"jose.{name}", node, state, frame, "decrypt")
        elif name == "decodeJwt":
            self._decoded(it, node, frame, "jose.decodeJwt")
        elif name == "importPKCS8":
            self.secret(it, self.arg(args, 0), "PRIVATE_KEY", "jose.importPKCS8", node, state,
                        frame, "sign")
        elif name == "base64url.decode":
            return derive(args[:1], state)
        return UNKNOWN

    # ------------------------------------------------------------------ middleware with a secret
    def _guard(self, it: Interpreter, value: Value | None, api: str, node: Node, state: State,
               frame: Frame, does: str = "sign") -> Value:
        if value is not None:
            for obj in it.objects(value, state):
                if obj.cls == "[]":
                    value = join(*[v for k, v in obj.fields.items() if k not in NOTES] or [UNKNOWN])
            it.callback(value, [], state, node)
            self.secret(it, value, "SECRET", api, node, state, frame, does)
        return UNKNOWN

    def _session(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
                 frame: Frame) -> Value | None:
        return None if name else self._guard(it, self.option(
            it, self.arg(args, 0), "secret", state), "express-session", node, state, frame)

    def _cookiesession(self, it: Interpreter, name: str, args: list[Value], node: Node,
                       state: State, frame: Frame) -> Value | None:
        options = self.arg(args, 0)
        found = self.option(it, options, "keys", state) or self.option(it, options, "secret", state)
        return self._guard(it, found, "cookie-session", node, state, frame)

    def _cookieparser(self, it: Interpreter, name: str, args: list[Value], node: Node,
                      state: State, frame: Frame) -> Value | None:
        return self._guard(it, self.arg(args, 0), "cookie-parser", node, state, frame) \
            if not name else None

    def _expressjwt(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
                    frame: Frame) -> Value | None:
        self.verifies = True
        options = self.arg(args, 0)
        if self._unsigned(it, options, "algorithms", state):
            self.report(it, "KN035", "TOKEN_WITHOUT_SIGNATURE", "express-jwt", node, frame,
                        {"does": ["verify"]})
        return self._guard(it, self.option(it, options, "secret", state), "express-jwt", node,
                           state, frame, "verify")

    def _nestjwt(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
                 frame: Frame) -> Value | None:
        if name == "JwtModule.register":
            self.verifies = True
            return self._guard(it, self.option(it, self.arg(args, 0), "secret", state),
                               "@nestjs/jwt", node, state, frame)
        if name == "JwtModule.registerAsync":
            self.verifies = True
            factory = self.option(it, self.arg(args, 0), "useFactory", state)
            made = it.callback(factory, [], state, node) if factory is not None else None
            return self._guard(it, self.option(it, made, "secret", state), "@nestjs/jwt", node,
                               state, frame)
        return None

    # ------------------------------------------------------------------ files and tables
    def _file(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
              frame: Frame) -> Value:
        """What is written to a path is what a later read of the same path gives."""
        shown = it.memory.path_text(it.memory.first(node), frame.node if it.in_function else None) \
            if args else ""
        place = ("file", frame.module.path, shown)
        done = next((a for a in reversed(args) if any(x[0] == "f" for x in a)), None)
        if name in FILE_WRITERS:
            it.memory.write(node, [place], self.arg(args, 1))
            if key_name(shown):
                self.leaving.append((frame, node, "file", self.arg(args, 1)))
            if done is not None:
                it.callback(done, [NULL], state, node)
            return NULL
        known = it.recall(place, None, state)
        found = known if known is not None else held(f"file:{shown[:40]}")
        if done is not None:
            it.callback(done, [NULL, found], state, node)
        return found

    def _on_map(self, it: Interpreter, atom: Atom, obj: Obj, name: str, args: list[Value],
                node: Node, state: State, frame: Frame) -> Value | None:
        if name == "set":
            it.memory.write(node, [it.tables.get(atom[1])], self.arg(args, 1))
            box, value = state.writable(atom[1]), self.arg(args, 1)
            box.fields[REST] = join(box.fields[REST], value) if REST in box.fields else value
            return frozenset({atom})
        return it.item(frozenset({atom}), None, state) if name == "get" else UNKNOWN

    def _on_json(self, it: Interpreter, atom: Atom, obj: Obj, name: str, args: list[Value],
                 node: Node, state: State, frame: Frame) -> Value | None:
        return frozenset({atom}) if name in ("toString", "trim") else UNKNOWN

    def handed(self, it: Interpreter, args: list[Value], state: State, node: Node) -> None:
        """`app.register(fastifyJwt, { secret })`"""
        if any(a == ("m", "#fastify") for a in self.arg(args, 0)):
            self.verifies = True
            found = self.option(it, self.arg(args, 1), "secret", state)
            self._guard(it, found, "fastify secret plugin", node, state, it.frames[-1])

    def _aesjs(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
               frame: Frame) -> Value | None:
        return self.buffer(it, state, derive(args[:1], state)) if name.startswith("utils.") else None

    def _on_aesjs(self, it: Interpreter, atom: Atom, obj: Obj, name: str, args: list[Value],
                  node: Node, state: State, frame: Frame) -> Value | None:
        if name in ("encrypt", "decrypt"):
            mode, api = obj.fields["mode"], f"aesjs.{obj.fields['mode'].lower()}.{name}"
            if mode == "ECB":
                self.report(it, "KN013", "ECB_MODE", api, node, frame,
                            {"does": [name], "mode": mode}, algorithm="AES")
            self.secret(it, obj.fields["key"], "KEY", api, node, state, frame, name)
            if name == "encrypt" and mode != "ECB":
                self.nonce(it, obj.fields["iv"], obj.fields["key"], mode, api, node, state, frame)
        return UNKNOWN

    # ------------------------------------------------------------------ node-forge
    def _forge(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
               frame: Frame) -> Value | None:
        a = [self.arg(args, i) for i in range(4)]
        api = f"forge.{name}"
        if name.startswith("random."):
            return self.buffer(it, state, STRONG)
        if name in ("cipher.createCipher", "cipher.createDecipher"):
            does = "encrypt" if name.endswith("Cipher") and "De" not in name else "decrypt"
            mode = self.algorithm(it, self.strings(a[0]), api, node, frame, does)
            facts = self.secret(it, a[1], "KEY", api, node, state, frame, does)
            return it.new("ForgeCipher", state, {"facts": [facts] if facts else [], "mode": mode,
                                                 "does": does, "key": a[1]})
        if name in ("pkcs5.pbkdf2", "pbkdf2"):
            self.salt(it, a[1], a[2], api, node, state, frame)
            return self._derived(it, a[0], a[3], "PASSWORD", api, node, state, frame, args)
        if name.startswith("md.") and name.endswith(".create"):
            names = [name.split(".")[1]]
            self.hashed(it, names, api, node, frame)
            return it.new("Hash", state, {"names": names, "parts": []})
        if name == "hmac.create":
            return it.new("ForgeMac", state)
        if name in ("pki.rsa.generateKeyPair", "rsa.generateKeyPair"):
            bits = self.option(it, a[0], "bits", state) or a[0]
            self._pair(it, ["RSA"], bits, None, api, node, frame)
            return UNKNOWN
        if name == "pki.privateKeyFromPem":
            self._private(it, a[0], api, node, state, frame)
            return UNKNOWN
        if name.startswith("util.") and re.search(r"hexToBytes|createBuffer|encode|decode|ToHex",
                                                  name):
            return self.buffer(it, state, derive([a[0]], state)) if args else UNKNOWN
        return None

    def _on_forgecipher(self, it: Interpreter, atom: Atom, obj: Obj, name: str, args: list[Value],
                        node: Node, state: State, frame: Frame) -> Value | None:
        if name == "start" and obj.fields["does"] == "encrypt" and obj.fields["mode"] != "ECB":
            value = self.option(it, self.arg(args, 0), "iv", state)
            if value is None and not any(o.cls == "{}" for o in it.objects(
                    self.arg(args, 0), state)):
                value = self.arg(args, 0)
            if value is not None:
                self.nonce(it, value, obj.fields["key"], obj.fields["mode"],
                           "forge.cipher.start", node, state, frame,
                           "NONCE" if obj.fields["mode"] in ("GCM", "CTR") else "IV")
        elif name == "update":
            self._input(obj.fields["facts"], self.arg(args, 0), state)
        return UNKNOWN

    def _on_forgemac(self, it: Interpreter, atom: Atom, obj: Obj, name: str, args: list[Value],
                     node: Node, state: State, frame: Frame) -> Value | None:
        if name == "start":
            self.secret(it, self.arg(args, 1), "KEY", "forge.hmac.start", node, state, frame, "sign")
        return UNKNOWN

    # ------------------------------------------------------------------ NaCl
    def _nacl(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
              frame: Frame) -> Value | None:
        api = f"nacl.{name}"
        if name == "randomBytes":
            size = self.numbers(self.arg(args, 0))
            return self.buffer(it, state, STRONG, int(size[0]) if len(size) == 1 else None)
        spots = {"secretbox": (1, 2), "box": (1, 3), "box.after": (1, 2)}
        if name in spots:
            nonce, key = (self.arg(args, i) for i in spots[name])
            facts = [self.secret(it, key, "KEY", api, node, state, frame, "encrypt"),
                     self.nonce(it, nonce, key, "SECRETBOX", api, node, state, frame, "NONCE")]
            self._input([f for f in facts if f], self.arg(args, 0), state)
            return UNKNOWN
        if name in ("secretbox.open", "box.open", "box.open.after"):
            self.secret(it, self.arg(args, -1 + len(args)) if args else NULL, "KEY", api, node,
                        state, frame, "decrypt")
            return UNKNOWN
        if name in ("sign.keyPair.fromSeed", "box.keyPair.fromSecretKey",
                    "sign.keyPair.fromSecretKey"):
            self.secret(it, self.arg(args, 0), "PRIVATE_KEY", api, node, state, frame, "sign")
            return UNKNOWN
        if name in ("sign", "sign.detached"):
            self.secret(it, self.arg(args, 1), "PRIVATE_KEY", api, node, state, frame, "sign")
            return UNKNOWN
        return UNKNOWN

    def _noble(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
               frame: Frame) -> Value | None:
        """@noble/ciphers: `gcm(key, nonce).encrypt(data)`; @noble/hashes: `pbkdf2(hash, ..)`"""
        api, first = f"noble.{name}", self.arg(args, 0)
        if name == "randomBytes":
            size = self.numbers(first)
            return self.buffer(it, state, STRONG, int(size[0]) if len(size) == 1 else None)
        if name == "managedNonce":  # the library makes the nonce
            return frozenset({("m", "#noble.managed")})
        if name in _NOBLE:
            return it.new("Noble", state, {"mode": _NOBLE[name], "name": name, "key": first,
                                           "nonce": self.arg(args, 1)})
        if name in ("pbkdf2", "pbkdf2Async"):
            self.salt(it, self.arg(args, 2), self.option(it, self.arg(args, 3), "c", state), api,
                      node, state, frame)
            return self.buffer(it, state, derive([self.arg(args, 1)], state))
        if name in ("scrypt", "scryptAsync", "argon2id", "argon2i", "argon2d", "argon2idAsync"):
            self.salt(it, self.arg(args, 1), None, api, node, state, frame)
            return self.buffer(it, state, derive([first], state))
        if name in ("hmac", "hkdf"):
            if name == "hmac":
                self.secret(it, self.arg(args, 1), "KEY", api, node, state, frame, "sign")
            else:
                self.secret(it, self.arg(args, 1), "KEY_MATERIAL", api, node, state, frame, "derive")
            parts = [self.arg(args, 1)] + ([self.arg(args, 2)] if name == "hmac" else [])
            return self.buffer(it, state, derive(parts, state))
        if re.fullmatch(r"sha\w+|blake\w+|keccak\w+|ripemd160|md5", name):
            return self.buffer(it, state, derive([first], state))
        return None

    def _on_noble(self, it: Interpreter, atom: Atom, obj: Obj, name: str, args: list[Value],
                  node: Node, state: State, frame: Frame) -> Value | None:
        if name in ("encrypt", "decrypt"):
            mode, api = obj.fields["mode"], f"noble.{obj.fields['name']}.{name}"
            if mode == "ECB":
                self.report(it, "KN013", "ECB_MODE", api, node, frame,
                            {"does": [name], "mode": mode}, algorithm="AES")
            facts = [self.secret(it, obj.fields["key"], "KEY", api, node, state, frame, name)]
            if name == "encrypt" and mode not in ("ECB", "SIV"):
                facts.append(self.nonce(it, obj.fields["nonce"], obj.fields["key"], mode, api, node,
                                        state, frame, "IV" if mode == "CBC" else "NONCE"))
            self._input([f for f in facts if f], self.arg(args, 0), state)
        return UNKNOWN

    def _on_stable(self, it: Interpreter, atom: Atom, obj: Obj, name: str, args: list[Value],
                   node: Node, state: State, frame: Frame) -> Value | None:
        """@stablelib: `new ChaCha20Poly1305(key).seal(nonce, plaintext, associatedData)`"""
        if name in ("seal", "open"):
            api, does = f"stablelib.{obj.fields['name']}.{name}", \
                "encrypt" if name == "seal" else "decrypt"
            facts = [self.secret(it, obj.fields["key"], "KEY", api, node, state, frame, does)]
            if name == "seal":
                facts.append(self.nonce(it, self.arg(args, 0), obj.fields["key"], "CHACHA20", api,
                                        node, state, frame, "NONCE"))
            self._input([f for f in facts if f], self.arg(args, 1), state)
        return UNKNOWN

    def _sodium(self, it: Interpreter, name: str, args: list[Value], node: Node, state: State,
                frame: Frame) -> Value | None:
        api = f"sodium.{name}"
        if name == "randombytes_buf":
            for atom in self.arg(args, 0):
                if atom[0] == "o":
                    it.fill(atom, STRONG, state)
            return self.buffer(it, state, STRONG)
        spots = {"crypto_secretbox_easy": (1, 2)} if name == "crypto_secretbox_easy" else {
            name: (3, 4)} if re.fullmatch(r"crypto_aead_\w+_encrypt", name) else {}
        if name in spots and len(args) in (3, 4, 5, 6):
            nonce, key = (self.arg(args, i) for i in spots[name])
            self.secret(it, key, "KEY", api, node, state, frame, "encrypt")
            self.nonce(it, nonce, key, "SECRETBOX", api, node, state, frame, "NONCE")
            return UNKNOWN
        if name in ("from_string", "from_hex", "from_base64"):
            return self.buffer(it, state, derive(args[:1], state))
        return UNKNOWN
