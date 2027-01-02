"""Model of the Java library calls that matter for keys, IVs, salts and random numbers.

Any call that is not modelled returns an unknown value and makes arrays passed to it unknown.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from tree_sitter import Node

from .values import (
    CONTENT,
    DATA,
    NULL,
    PRNG,
    REST,
    STRONG,
    TIME,
    UNKNOWN,
    Obj,
    State,
    Value,
    concrete,
    const,
    derive,
    join,
    origins,
)

if TYPE_CHECKING:
    from .interpreter import Frame, Interpreter

SITE = "made at"  # node that made a Cipher or its parameters
_MODES = {1: "encrypt", 2: "decrypt", 3: "encrypt", 4: "decrypt"}
BROKEN_CIPHERS = {"DES", "DESEDE", "TRIPLEDES", "RC2", "RC4", "ARCFOUR", "RC5", "BLOWFISH", "IDEA",
                  "SKIPJACK", "TEA", "XTEA"}
BROKEN_HASHES = {"MD2", "MD4", "MD5", "SHA", "SHA1"}
BLOCK_CIPHERS = {"AES", "ARIA", "CAMELLIA", "SM4", "TWOFISH", "SERPENT", "SEED"}
MIN_ITERATIONS = 1000  # NIST SP 800-132 section 5.2
MIN_BITS = {"RSA": 2048, "DSA": 2048, "DH": 2048, "DIFFIEHELLMAN": 2048, "RSASSA-PSS": 2048,
            "EC": 224, "ECDSA": 224, "ECDH": 224}  # NIST SP 800-131A
_CURVE_BITS = re.compile(r"(?:secp|sect|prime|brainpoolP|P-)(\d{3})", re.IGNORECASE)
_RANDOM_OUTPUT = {"nextInt", "nextLong", "nextDouble", "nextFloat", "nextBoolean", "nextGaussian",
                  "ints", "longs", "doubles", "generateSeed", "next"}
_EXTRACTS = re.compile(r"hkdf|rfc_?6979|drbg|^kdf$|^(?:hmac)?_?extract(?:_?prk)?$", re.IGNORECASE)
# methods whose result depends only on their inputs
PURE = {"decode", "decodeHex", "decodeBase64", "parseHexBinary", "parseBase64Binary", "parseHex",
         "encode", "encodeToString", "encodeHex", "encodeHexString", "encodeBase64",
         "encodeBase64String", "printHexBinary", "formatHex", "toHexString", "copyOf",
         "copyOfRange", "valueOf", "toString", "getBytes", "toCharArray", "clone", "toByteArray",
         "substring", "concat", "format", "join", "reverse", "replace", "replaceAll", "trim",
         "strip", "toUpperCase", "toLowerCase", "intern", "parseInt", "parseLong", "parseByte",
         "parseShort", "intValue",
         "longValue", "byteValue", "charAt", "hashCode", "requireNonNull", "repeat", "abs",
         "toArray", "chars", "formatted", "getTime", "toEpochMilli", "multiply", "add", "xor"}
_STRINGS = {
    "toUpperCase": str.upper, "toLowerCase": str.lower, "trim": str.strip, "strip": str.strip,
    "length": len, "isEmpty": lambda s: not s, "intern": lambda s: s, "toString": lambda s: s,
}


def call(vm: Interpreter, receiver: Value | None, type_name: str, name: str, args: list[Value],
         node: Node, state: State, frame: Frame) -> Value:
    vm.use(receiver or UNKNOWN)
    for value in args:
        vm.use(value)
    ctx = _Call(vm, receiver, type_name, name, args, node, state, frame)
    if name == "new":
        return ctx.construct()
    return ctx.static() if receiver is None else ctx.instance()


class _Call:
    def __init__(self, vm: Interpreter, receiver: Value | None, type_name: str, name: str,
                 args: list[Value], node: Node, state: State, frame: Frame) -> None:
        self.vm, self.receiver, self.type, self.name = vm, receiver, type_name, name
        self.args, self.node, self.state, self.frame = args, node, state, frame

    # ------------------------------------------------------------------ helpers
    def report(self, rule: str, reason: str, api: str, **extra: object) -> None:
        self.vm.report(rule, reason, api, self.node, self.frame, **extra)

    def origin(self, value: Value) -> set[str]:
        return origins(value, self.state.heap)

    def arg(self, index: int) -> Value:
        return self.args[index] if index < len(self.args) else UNKNOWN

    def strings(self, value: Value) -> list[str]:
        return [a[1] for a in value if a[0] == "c" and isinstance(a[1], str)]

    def numbers(self, value: Value) -> list[int]:
        return [a[1] for a in value if a[0] == "c" and type(a[1]) is int]

    def content(self, value: Value) -> Value | None:
        """Text of an unmodified byte/char array made from a known string."""
        objects = self.vm.objects(value, self.state)
        if objects and len(objects) == len(value) and all(CONTENT in o.fields for o in objects):
            return join(*[o.fields[CONTENT] for o in objects])
        return None

    def pure(self, *values: Value) -> Value:
        return derive(values, self.state.heap)

    def array(self, content: Value) -> Value:
        return self.vm.new("[]", self.state, {REST: content})

    def fill(self, target: Value, content: Value) -> None:
        for obj in self.vm.objects(target, self.state):
            if obj.cls == "[]":
                size = obj.fields.get("length")
                obj.fields = {REST: content, **({"length": size} if size else {})}

    def unmodelled(self) -> Value:
        for value in self.args:
            self.fill(value, UNKNOWN)
        return UNKNOWN

    def _array(self, atom: tuple) -> Obj | None:
        obj = self.state.heap.get(atom[1]) if atom[0] == "o" else None
        return obj if obj is not None and obj.cls == "[]" else None

    def empty(self, atom: tuple) -> bool:
        obj = self._array(atom)
        return atom == ("c", "") or obj is not None and (
            obj.fields.get("length") == const(0) or obj.fields.get(CONTENT) == const(""))

    def without_placeholder(self, value: Value) -> Value:
        """Drop an empty default (`password == null ? new char[0] : ...`) if anything else is left."""
        return frozenset(a for a in value if not self.empty(a)) or value

    def usable(self, value: Value) -> Value:
        """Keys and IVs the library accepts: it refuses empty ones."""
        value = frozenset(a for a in value if not self.empty(a))
        if any(_EXTRACTS.search(name) for name in self.vm.names()[-3:]):
            # the first HMAC key of HKDF is its salt: public, often fixed or all zeros (RFC 5869)
            value = frozenset(a for a in value if self.origin(frozenset({a})) != {"const"})
        return value or UNKNOWN

    def check(self, value: Value, const_rule: str, reason: str, api: str) -> None:
        found = self.origin(self.without_placeholder(value))
        if "const" in found:
            self.report(const_rule, f"{reason}_CONSTANT", api, partial=bool(found - {"const"}))
        for source in ("prng", "time"):
            if source in found:
                self.report("KN002", f"{reason}_FROM_{source.upper()}", api,
                            partial=bool(found - {source}))

    def check_iterations(self, value: Value, api: str) -> None:
        low = [n for n in self.numbers(value) if 0 < n < MIN_ITERATIONS]  # 0 is refused
        if low:
            self.report("KN033", "KDF_ITERATIONS_TOO_LOW", api, iterations=min(low))

    # ------------------------------------------------------------------ constructors
    def construct(self) -> Value:
        kind, args = self.type, self.args
        if kind == "SecretKeySpec" and args:
            self.check(self.usable(args[0]), "KN001", "KEY", "SecretKeySpec")
        elif kind in ("DESKeySpec", "DESedeKeySpec") and args:
            self.check(args[0], "KN001", "KEY", kind)
        elif kind == "IvParameterSpec" and args:
            self.check(self.usable(args[0]), "KN003", "IV", "IvParameterSpec")
            return self.vm.new(kind, self.state, {SITE: const(self.node.id)})
        elif kind == "GCMParameterSpec" and len(args) >= 2:
            self.check(args[1], "KN003", "NONCE", "GCMParameterSpec")
            # a short tag: a forgery is guessed with probability 2^-t (NIST SP 800-38D allows 96+)
            sizes = self.numbers(args[0])
            bits = [v for v in sizes if 0 < v < 128]
            if bits and len(bits) == len(sizes):
                self.report("KN005", "GCM_TAG_TOO_SHORT", "GCMParameterSpec", tag_bits=min(bits))
            return self.vm.new(kind, self.state, {SITE: const(self.node.id)})
        elif kind == "PBEKeySpec" and args:
            self.check(args[0], "KN001", "PASSWORD", "PBEKeySpec")
            if len(args) >= 3:
                self.check(args[1], "KN033", "SALT", "PBEKeySpec")
                self.check_iterations(args[2], "PBEKeySpec")
        elif kind == "PBEParameterSpec" and len(args) >= 2:
            self.check(args[0], "KN033", "SALT", "PBEParameterSpec")
            self.check_iterations(args[1], "PBEParameterSpec")
        elif kind == "KeyParameter" and args:  # Bouncy Castle
            self.check(self.usable(args[0]), "KN001", "KEY", kind)
        elif kind == "ParametersWithIV" and len(args) >= 2:
            self.check(self.usable(args[1]), "KN003", "IV", kind)
        elif kind == "AEADParameters" and len(args) >= 3:
            self.check(self.usable(args[2]), "KN003", "NONCE", kind)
        elif kind in ("MACSigner", "MACVerifier") and args:  # Nimbus JOSE
            self.check(self.usable(args[0]), "KN001", "KEY", kind)
        elif kind == "PKCS5S2ParametersGenerator":
            return self.vm.new(kind, self.state)
        elif kind == "RSAKeyGenParameterSpec" and args:
            self.key_size({"RSA"}, args[0], kind)
        elif kind == "ECGenParameterSpec" and args:
            self.curve(args[0])
        elif kind == "SecureRandom":
            if args:
                self.seed(args[0], "SecureRandom")
            return self.vm.new("SecureRandom", self.state)
        elif kind == "Random":
            return self.vm.new("Random", self.state)
        elif kind == "Date" and not args:
            return TIME
        elif kind in ("String", "BigInteger", "Integer", "Long", "BigDecimal"):
            if len(args) == 2 and "SecureRandom" in self.vm.kinds(args[1], self.state):
                return STRONG  # new BigInteger(bits, random)
            if len(args) == 2 and "Random" in self.vm.kinds(args[1], self.state):
                return PRNG
            if not args:
                return const("")
            if (content := self.content(args[0])) is not None:
                return content
            return args[0] if concrete(args[0]) else self.pure(args[0])
        elif kind in ("Byte", "Short", "Character", "Boolean", "Double", "Float") and args:
            return args[0]
        elif kind in ("StringBuilder", "StringBuffer"):
            initial = args[0] if args and self.strings(args[0]) else const("")
            return self.vm.new("Text", self.state, {"text": initial})
        elif kind in ("ArrayList", "LinkedList", "Vector", "Stack"):
            return self.vm.new("List", self.state)
        elif kind in ("HashMap", "LinkedHashMap", "TreeMap", "Hashtable", "ConcurrentHashMap",
                      "Properties"):
            return self.vm.new("Map", self.state)
        return UNKNOWN

    def seed(self, value: Value, api: str) -> None:
        found = self.origin(value)
        for source, label in (("const", "CONSTANT"), ("time", "FROM_TIME"), ("prng", "FROM_PRNG")):
            if source in found:
                self.report("KN002", f"SEED_{label}", api, partial=bool(found - {source}))

    def key_size(self, algorithms: set[str], value: Value, api: str) -> None:
        for algorithm in sorted(algorithms):
            minimum = MIN_BITS.get(algorithm.upper())
            low = [n for n in self.numbers(value) if minimum and 0 < n < minimum]
            if low:
                self.report("KN034", "KEY_SIZE_TOO_SMALL", api, algorithm=algorithm,
                            key_bits=min(low))

    def curve(self, value: Value) -> None:
        for curve in self.strings(value):
            bits = _CURVE_BITS.search(curve)
            if bits and int(bits.group(1)) < 224:
                self.report("KN034", "CURVE_TOO_SMALL", "ECGenParameterSpec",
                            key_bits=int(bits.group(1)))

    # ------------------------------------------------------------------ static calls
    def static(self) -> Value:
        kind, name, args = self.type, self.name, self.args
        if name in ("getInstance", "getInstanceStrong"):
            return self.get_instance()
        if kind == "System":
            if name == "arraycopy" and len(args) == 5:
                self.copy(args[0], args[2])
                return UNKNOWN
            return TIME if name in ("currentTimeMillis", "nanoTime") else UNKNOWN
        if kind == "SCrypt" and name == "generate" and len(args) == 6:  # Bouncy Castle
            self.check(args[1], "KN033", "SALT", "SCrypt.generate")
        elif kind in ("BCrypt", "OpenBSDBCrypt") and name == "generate" and len(args) == 3:
            self.check(args[1], "KN033", "SALT", f"{kind}.generate")
        elif kind == "Keys" and name == "hmacShaKeyFor" and args:  # jjwt
            self.check(self.usable(args[0]), "KN001", "KEY", "Keys.hmacShaKeyFor")
        elif kind == "Algorithm" and name in ("HMAC256", "HMAC384", "HMAC512") and args:  # java-jwt
            self.check(self.usable(args[0]), "KN001", "KEY", f"Algorithm.{name}")
        if kind == "Math" and name == "random":
            return PRNG
        if kind == "ThreadLocalRandom" and name == "current":
            return self.vm.new("Random", self.state)
        if kind in ("RandomStringUtils", "RandomUtils"):
            return PRNG
        if kind == "UUID" and name == "randomUUID":
            return STRONG
        if kind == "Instant" and name == "now":
            return TIME
        if kind == "Arrays" and name == "fill" and len(args) >= 2:
            if len(args) == 4:  # a range only
                self.copy(args[-1], args[0])
            else:
                self.fill(args[0], args[-1])
            return UNKNOWN
        if kind in ("Arrays", "List") and name in ("asList", "of"):
            return self.vm.new("List", self.state, dict(enumerate(args)))
        if kind == "Base64" and name.startswith("get"):
            return UNKNOWN  # an encoder or decoder: `decode` depends on its argument only
        if name in PURE and args:
            known = concrete(args[0])
            if kind == "String" and name in ("valueOf", "copyValueOf") and (
                    text := self.content(args[0])) is not None:
                return text
            if name == "valueOf" and len(args) == 1 and known:
                if kind == "String":
                    return frozenset(("c", str(k)) for k in known if k is not None) or UNKNOWN
                return args[0]
            if name in ("parseInt", "parseLong") and known:
                try:
                    return frozenset(("c", int(k)) for k in known)
                except (TypeError, ValueError):
                    return UNKNOWN
            data = args[:1] if name in ("copyOf", "copyOfRange", "requireNonNull") else args
            if name == "requireNonNull":
                return args[0]
            return self.pure(*data) if name in ("valueOf", "toString", "abs") else self.array(
                self.pure(*data))
        return self.unmodelled()

    def get_instance(self) -> Value:
        kind, names = self.type, self.strings(self.arg(0))
        if kind == "SecureRandom":
            return self.vm.new("SecureRandom", self.state)
        result = self.vm.new(kind, self.state, {"algorithm": self.arg(0), "data": DATA,
                                                SITE: const(self.node.id)})
        if kind in ("Cipher", "KeyGenerator", "SecretKeyFactory"):
            for transformation in names:
                self.cipher(transformation, kind, result)
        elif kind == "MessageDigest":
            for algorithm in names:
                if algorithm.upper().replace("-", "") in BROKEN_HASHES:
                    self.later(result, "KN032", "BROKEN_HASH", "MessageDigest.getInstance",
                               algorithm=algorithm)
        return result

    def later(self, target: Value, rule: str, reason: str, api: str, **extra: object) -> None:
        node, frame = self.node, self.frame
        self.vm.defer(target, lambda: self.vm.report(rule, reason, api, node, frame, **extra))

    def cipher(self, transformation: str, kind: str, target: Value) -> None:
        parts = [p.strip() for p in transformation.split("/")]
        algorithm = parts[0].upper()
        api = f"{kind}.getInstance"
        weak_pbe = algorithm.startswith("PBE") and re.search(
            r"AND(?:DES|TRIPLEDES|DESEDE|RC2|RC4)|WITHMD[25]", algorithm)
        if algorithm.split("_")[0] in BROKEN_CIPHERS or weak_pbe:
            self.later(target, "KN031", "BROKEN_CIPHER", api, algorithm=transformation)
        elif kind == "Cipher" and algorithm.split("_")[0] in BLOCK_CIPHERS:
            if len(parts) == 1:
                self.later(target, "KN013", "DEFAULT_MODE_IS_ECB", api, algorithm=transformation)
            elif parts[1].upper() == "ECB":
                self.later(target, "KN013", "ECB_MODE", api, algorithm=transformation)

    def copy(self, source: Value, target: Value) -> None:
        source = self.without_placeholder(source)
        content = self.pure(source)
        for obj in self.vm.objects(target, self.state):
            current = origins(frozenset({("o", k) for k, o in self.state.heap.items()
                                         if o is obj}), self.state.heap)
            # constant bytes copied next to random ones (a fixed prefix) keep the array random
            if self.origin(source) != {"const"} or current == {"const"}:
                self.fill(frozenset({("o", k) for k, o in self.state.heap.items() if o is obj}),
                          content)

    # ------------------------------------------------------------------ instance calls
    def instance(self) -> Value:
        value = self.receiver - NULL  # a call on null throws: there is no result to judge
        if not value:
            return self.unmodelled()
        if self.name in ("getBytes", "toCharArray"):
            value = self.without_placeholder(value)
        known = concrete(value)
        if known and all(isinstance(k, str) for k in known):
            return self.string(known)
        if self.name == "withSalt" and self.args:  # Argon2Parameters.Builder
            self.check(self.args[0], "KN033", "SALT", "Argon2Parameters.withSalt")
        if self.name == "nextBytes" and self.vm.kinds(value, self.state) >= {
                "Random", "SecureRandom"}:  # which one depends on the constructor that ran
            self.fill(self.arg(0), join(PRNG, STRONG))
            return UNKNOWN
        results = [r for obj in self.vm.objects(value, self.state)
                   if (r := self.on_object(obj)) is not None]
        if results:
            return join(*results)
        if self.name in ("decode", "decodeHex", "decodeBase64", "encodeToString", "encode",
                         "parseHex", "formatHex", "encodeHexString") and self.args:
            return self.array(self.pure(*self.args[:1]))
        if self.name in PURE:
            if value == UNKNOWN:
                self.unmodelled()
                return UNKNOWN
            content = self.pure(value, *self.args) if self.name in (
                "concat", "add", "xor", "multiply") else self.pure(value)
            return self.array(content) if self.name in (
                "getBytes", "toCharArray", "clone", "toByteArray") else content
        if self.name in ("equals", "isEmpty", "length", "size", "contains"):
            return UNKNOWN
        return self.unmodelled()

    def string(self, known: list[str]) -> Value:
        name = self.name
        if name in _STRINGS and not self.args:
            return frozenset(("c", _STRINGS[name](k)) for k in known)
        if name in ("getBytes", "toCharArray"):
            return self.vm.new("[]", self.state, {
                REST: DATA, CONTENT: frozenset(("c", k) for k in known)})
        if name == "split" and len(known) == 1 and self.strings(self.arg(0)):
            by = self.strings(self.arg(0))[0].replace("\\", "")
            parts = known[0].split(by) if by else list(known[0])  # "abc".split("") in Java
            return self.vm.new("[]", self.state, dict(enumerate(map(const, parts))) | {
                REST: UNKNOWN, "length": const(len(parts))})
        other = [concrete(a) for a in self.args]
        if len(known) == 1 and other and all(o is not None and len(o) == 1 for o in other):
            text, plain = known[0], [o[0] for o in other]
            try:
                if name == "equals":
                    return const(text == plain[0])
                if name == "equalsIgnoreCase":
                    return const(text.lower() == str(plain[0]).lower())
                if name in ("startsWith", "endsWith", "contains"):
                    return const({"startsWith": text.startswith, "endsWith": text.endswith,
                                  "contains": text.__contains__}[name](plain[0]))
                if name == "concat":
                    return const(text + plain[0])
                if name == "replace":
                    return const(text.replace(plain[0], plain[1]))
                if name == "substring":
                    return const(text[plain[0]:plain[1] if len(plain) > 1 else None])
                if name == "charAt":
                    return const(ord(text[plain[0]]))
            except (TypeError, IndexError, ValueError):
                return DATA
        if name in ("equals", "equalsIgnoreCase", "startsWith", "endsWith", "contains", "matches"):
            return UNKNOWN
        return self.pure(self.receiver, *self.args)

    def on_object(self, obj: Obj) -> Value | None:
        handler = getattr(self, f"_on_{obj.cls}", None) if obj.cls.isidentifier() else None
        if handler:
            return handler(obj)
        if obj.cls == "[]" and self.name == "clone":
            return self.vm.new("[]", self.state, dict(obj.fields))
        return None

    def _random(self, output: Value) -> Value:
        if self.name == "nextBytes":
            self.fill(self.arg(0), output)
        return output if self.name in _RANDOM_OUTPUT else UNKNOWN

    def _on_SecureRandom(self, _: Obj) -> Value:
        if self.name == "setSeed":
            self.seed(self.arg(0), "SecureRandom.setSeed")
        return self._random(STRONG)

    def _on_Random(self, _: Obj) -> Value:
        return self._random(PRNG)

    def _on_Cipher(self, obj: Obj) -> Value | None:
        """`init(mode, key, parameters)` says what this cipher and these parameters are for."""
        if self.name == "init" and self.args:
            modes = concrete(self.args[0]) or [None]
            told = {_MODES.get(m, "unknown") for m in modes}
            for item in (obj, *self.vm.objects(join(*self.args[1:]), self.state)):
                for site in concrete(item.fields.get(SITE, UNKNOWN)) or ():
                    self.vm.uses.setdefault(site, set()).update(told)
            if SITE not in obj.fields and told != {"decrypt"}:
                self.vm.loose.add(self.frame.cls.path)
        return None

    def _on_KeyStore(self, _: Obj) -> Value:
        passwords = {"load": 1, "store": 1, "getKey": 1, "setKeyEntry": 2}
        if self.name in passwords and len(self.args) > passwords[self.name]:
            empty = self.name == "load" and self.origin(self.args[0]) == {"null"}
            if not empty:  # load(null, ...) only creates an empty store
                self.check(self.args[passwords[self.name]], "KN001", "KEYSTORE_PASSWORD",
                           f"KeyStore.{self.name}")
        return UNKNOWN

    def _on_PKCS5S2ParametersGenerator(self, _: Obj) -> Value:
        if self.name == "init" and len(self.args) == 3:
            self.check(self.args[0], "KN001", "PASSWORD", "PKCS5S2ParametersGenerator.init")
            self.check(self.args[1], "KN033", "SALT", "PKCS5S2ParametersGenerator.init")
            self.check_iterations(self.args[2], "PKCS5S2ParametersGenerator.init")
        return UNKNOWN

    def _on_KeyPairGenerator(self, obj: Obj) -> Value:
        if self.name == "initialize" and self.args:
            algorithms = set(self.strings(obj.fields.get("algorithm", UNKNOWN)))
            self.key_size(algorithms, self.args[0], "KeyPairGenerator.initialize")
        return UNKNOWN

    def _on_MessageDigest(self, obj: Obj) -> Value:
        if self.name == "update" and self.args:
            obj.fields["data"] = self.pure(obj.fields.get("data", DATA), self.args[0])
            return UNKNOWN
        if self.name == "digest" and len(self.args) == 3:  # digest(output, offset, length)
            self.fill(self.args[0], obj.fields.get("data", DATA))
            obj.fields["data"] = DATA
            return UNKNOWN
        if self.name == "digest":
            content = self.pure(obj.fields.get("data", DATA), *self.args[:1])
            obj.fields["data"] = DATA
            return self.array(content)
        return UNKNOWN

    def _on_Text(self, obj: Obj) -> Value:
        current = obj.fields["text"]
        if self.name in ("append", "insert"):
            obj.fields["text"] = (self.vm.binary("+", current, self.arg(0), self.state)
                                  if self.name == "append" else self.pure(current, *self.args[1:]))
        elif self.name == "reverse":
            known = concrete(current)
            obj.fields["text"] = (frozenset(("c", str(k)[::-1]) for k in known) if known
                                  else self.pure(current))
        elif self.name == "toString":
            return current
        else:
            return UNKNOWN
        return self.receiver

    def _on_List(self, obj: Obj) -> Value:
        if self.name == "add" and self.args:
            size = sum(isinstance(k, int) for k in obj.fields)
            obj.fields[size] = self.args[-1]
        elif self.name == "set" and len(self.args) == 2:
            self.vm.write_index(self.receiver, concrete(self.args[0]), self.args[1], self.state)
        elif self.name in ("get", "remove") and obj.fields:
            return self.vm.read_index(self.receiver, concrete(self.arg(0)), self.state)
        return UNKNOWN

    def _on_Map(self, obj: Obj) -> Value:
        key = concrete(self.arg(0))
        if self.name in ("put", "setProperty", "putIfAbsent") and len(self.args) == 2:
            self.vm.write_index(self.receiver, key, self.args[1], self.state)
        elif self.name in ("get", "getProperty", "getOrDefault"):
            if key and all(k in obj.fields for k in key):
                return join(*[obj.fields[k] for k in key])
            if REST in obj.fields:
                return join(*obj.fields.values())
        elif self.name in ("load", "putAll"):
            obj.fields = {REST: UNKNOWN}
        return UNKNOWN
