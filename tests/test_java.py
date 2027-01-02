"""Java/JCA analyzer: project-written cases (no benchmark code is copied here)."""

from __future__ import annotations

import io
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from keynonce_guard.app import create_app
from keynonce_guard.config import Settings
from keynonce_guard.exploitability import assess
from keynonce_guard.java.analyzer import JavaAnalyzer
from keynonce_guard.source_facts import annotate_java

KEY = 'new SecretKeySpec({}, "AES");'


def scan(*sources: str) -> list[tuple[str, str]]:
    files = [(f"F{i}.java", s) for i, s in enumerate(sources)]
    result = JavaAnalyzer().analyze(files, "S-t", 1_000_000)
    assert not result.syntax_errors and not result.incomplete
    return [(f.rule_id, f.evidence["reason_codes"][0]) for f in result.findings]


def body(code: str, members: str = "") -> str:
    return f"class A {{ {members} void run(String in, byte[] raw) throws Exception {{ {code} }} }}"


MISUSE = {
    "literal_key": (body('byte[] k = "abc".getBytes(); ' + KEY.format("k")), "KN001"),
    "zero_key": (body(KEY.format("new byte[16]")), "KN001"),
    "decoded_key": (body(KEY.format('Base64.getDecoder().decode("QUJD")')), "KN001"),
    "hashed_literal_key": (body('MessageDigest d = MessageDigest.getInstance("SHA-256");'
                                + KEY.format('d.digest("pw".getBytes())')), "KN001"),
    "default_on_one_path": (body('String k = in != null ? in : "dev";'
                                 + KEY.format("k.getBytes()")), "KN001"),
    "key_from_random": (body("byte[] k = new byte[16]; new Random().nextBytes(k);"
                             + KEY.format("k")), "KN002"),
    "key_from_time": (body(KEY.format(
        "String.valueOf(System.currentTimeMillis()).getBytes()")), "KN002"),
    "iv_in_static_field": (body("new IvParameterSpec(IV);",
                                "static final byte[] IV = {1, 2, 3};"), "KN003"),
    "gcm_nonce_loop": (body("byte[] n = new byte[12]; for (int i = 0; i < n.length; i++) "
                            "n[i] = (byte) i; new GCMParameterSpec(128, n);"), "KN003"),
    "ecb_default": (body('Cipher.getInstance("AES");'), "KN013"),
    "broken_built_name": (body('String a = "DE" + "S"; Cipher.getInstance(a + "/CBC/NoPadding");'),
                          "KN031"),
    "broken_from_map": (body('Map<String, String> m = new HashMap<>(); m.put("c", "RC4"); '
                             'Cipher.getInstance(m.get("c"));'), "KN031"),
    "broken_from_switch": (body('String a; switch (2) { case 1: a = "AES/GCM/NoPadding"; break; '
                                'default: a = "DESede"; } Cipher.getInstance(a);'), "KN031"),
    "md5": (body('MessageDigest.getInstance("md5");'), "KN032"),
    "static_salt": (body('new PBEKeySpec(in.toCharArray(), "s".getBytes(), 600000, 256);'),
                    "KN033"),
    "few_iterations": (body("byte[] s = new byte[16]; new SecureRandom().nextBytes(s); "
                            "int n = 10 * 50; new PBEKeySpec(in.toCharArray(), s, n, 256);"),
                       "KN033"),
    "small_rsa": (body('KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); '
                       "g.initialize(1024);"), "KN034"),
    "small_curve": (body('new ECGenParameterSpec("secp192r1");'), "KN034"),
    "constant_seed": (body("new SecureRandom(new byte[]{1, 2});"), "KN002"),
    "setter_then_use": ("""class A { private String alg = "AES/GCM/NoPadding";
        void set(String a) { this.alg = a; }
        void go() throws Exception { Cipher.getInstance(alg); }
        static void main() throws Exception { A a = new A(); a.set("DES"); a.go(); } }""",
                        "KN031"),
    "through_subclass": ("""abstract class B { abstract byte[] key();
        void go() { new SecretKeySpec(key(), "AES"); } }
        class C extends B { byte[] key() { return "k".getBytes(); }
        static void main() { new C().go(); } }""", "KN001"),
    "through_char_array": (body('char[] c = "RC4".toCharArray(); '
                                "Cipher.getInstance(String.valueOf(c));"), "KN031"),
    "boxed_in_map": (body("Map<String, Byte> m = new HashMap<>(); m.put(\"a\", new Byte((byte) 7)); "
                          'byte b = m.get("a"); new IvParameterSpec(new byte[]{b, b});'), "KN003"),
    "used_before_replaced": (body('Cipher c = Cipher.getInstance("DES"); c.doFinal(raw); '
                                  'c = Cipher.getInstance("AES/GCM/NoPadding");'), "KN031"),
    "static_initialiser": ('class A { static final Object C = Cipher.getInstance("DES"); }',
                           "KN031"),
    "inside_lambda": (body('Runnable r = () -> { Cipher.getInstance("DES"); };'), "KN031"),
}

SAFE = {
    "parameter": body(KEY.format("raw")),
    "environment": body(KEY.format('System.getenv("KEY").getBytes()')),
    "named_secret": body(KEY.format('Vault.read("payments-key")')),
    "secure_random_iv": body("byte[] n = new byte[12]; new SecureRandom().nextBytes(n); "
                             "new GCMParameterSpec(128, n);"),
    "random_loop": body("SecureRandom r = new SecureRandom(); byte[] n = new byte[12]; "
                        "for (int i = 0; i < raw.length; i++) n[i] = (byte) r.nextInt(); "
                        "new IvParameterSpec(n);"),
    "prefix_plus_random": body("byte[] p = {1, 2}; byte[] n = new byte[12]; "
                               "new SecureRandom().nextBytes(n); System.arraycopy(p, 0, n, 0, 2); "
                               "new IvParameterSpec(n);"),
    "iv_read_from_message": body("byte[] iv = new byte[16]; ByteBuffer.wrap(raw).get(iv); "
                                 "new IvParameterSpec(iv);"),
    "field_filled_elsewhere": """class A { byte[] iv = new byte[16];
        void init() { new SecureRandom().nextBytes(iv); }
        void use() { new IvParameterSpec(iv); } }""",
    "dead_branch": body('int c = 2; String a = "DES"; if (c > 1) a = "AES/GCM/NoPadding"; '
                        "Cipher.getInstance(a);"),
    "context": """class A { static String id(String s) { return s; }
        static void main() throws Exception { id("DES"); Cipher.getInstance(
        id("AES/GCM/NoPadding")); } }""",
    "replaced_before_use": body('Cipher c = Cipher.getInstance("DES"); int v = 2; if (v > 1) '
                                'c = Cipher.getInstance("AES/GCM/NoPadding"); c.doFinal(raw);'),
    "char_array_modified": body('char[] c = "RC4".toCharArray(); c[0] = in.charAt(0); '
                                "Cipher.getInstance(String.valueOf(c));"),
    "random_without_crypto": body("int delay = new Random().nextInt(5);"),
    "rsa_transformation": body('Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");'),
    "strong_rsa": body('KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); '
                       "g.initialize(3072);"),
    "empty_password_default": body('KeyStore k = KeyStore.getInstance("JKS"); '
                                   "k.load(System.in, in == null ? new char[0] : "
                                   "in.toCharArray());"),
    "empty_field_default": """class A { String p = ""; void set(String x) { p = x; }
        void go(KeyStore k, InputStream i) { k.load(i, p.toCharArray()); } }""",
    "empty_keystore": body('KeyStore k = KeyStore.getInstance("PKCS12"); '
                           'k.load(null, "x".toCharArray());'),
    "modern_syntax": """record R(byte[] k) { SecretKeySpec s() { return new SecretKeySpec(k, "AES"); } }
        class B { String f(int x) { return switch (x) { case 1 -> "a"; default -> {
        yield "b"; } }; } }""",
}


@pytest.mark.parametrize("name", MISUSE)
def test_misuse_is_found(name: str) -> None:
    source, rule = MISUSE[name]
    assert {r for r, _ in scan(source)} == {rule}


@pytest.mark.parametrize("name", SAFE)
def test_safe_variant_is_silent(name: str) -> None:
    assert scan(SAFE[name]) == []


def test_constant_flows_between_files() -> None:
    assert scan("package p; class Cfg { static final String K = \"k\"; }",
                "package q; class U { void f() { new SecretKeySpec(Cfg.K.getBytes(), \"AES\"); } }"
                ) == [("KN001", "KEY_CONSTANT")]


def test_no_constant_value_is_copied_into_evidence() -> None:
    result = JavaAnalyzer().analyze([("A.java", body('String k = "CANARY-9f3"; '
        + KEY.format("k.getBytes()") + ' Cipher.getInstance("DES/CANARY 9f3");'))], "S", 10_000)
    assert len(result.findings) == 2
    assert "CANARY" not in "".join(f.model_dump_json() for f in result.findings)


def test_recursion_and_syntax_errors_do_not_stop_the_scan() -> None:
    result = JavaAnalyzer().analyze([
        ("A.java", ("class A { int f(int x) { return f(x - 1) + f(x - 2); } "
                   "void g() { while (true) { g(); } } }")),
        ("B.java", "class B { void h( { Cipher.getInstance(\"DES\"); } ")], "S", 10_000)
    assert [p for p, _ in result.syntax_errors] == ["B.java"]


def test_large_project_is_read_in_part_with_crypto_first() -> None:
    plain = [(f"P{i}.java", f"class P{i} {{ {'int a = 1;' * 50} }}") for i in range(6)]
    result = JavaAnalyzer().analyze([*plain, ("Z.java", body('Cipher.getInstance("DES");'))], "S", 100)
    assert [f.rule_id for f in result.findings] == ["KN031"]
    assert result.unread and "Z.java" not in result.unread


def test_initialiser_that_throws_does_not_stop_the_scan() -> None:
    source = """class A {
      static int made = 0;
      static { throw new IllegalStateException(); }
      static byte[] seal(byte[] key) throws Exception {
        return Cipher.getInstance("DES").doFinal(key); } }"""
    assert [f.rule_id for f in JavaAnalyzer().analyze([("A.java", source)], "S", 10**6).findings] == ["KN031"]


@pytest.mark.parametrize("source", [
    # a range fill keeps what the array already holds
    """class A { void f(byte[] hash) { byte[] k = new byte[16];
       System.arraycopy(hash, 0, k, 0, 8); java.util.Arrays.fill(k, 8, 16, (byte) 1);
       new SecretKeySpec(k, "AES"); } }""",
    # a field that is still null cannot be a constant password
    """class A { private String pass; A() { this(null); } A(String p) { pass = p; }
       void seal() { new PBEKeySpec(pass.toCharArray()); }
       static void run() { new A().seal(); } }"""])
def test_unknown_material_is_not_called_constant(source: str) -> None:
    assert JavaAnalyzer().analyze([("A.java", source)], "S", 10**6).findings == []


def _class_of(source: str) -> str:
    found = JavaAnalyzer().analyze([("A.java", source)], "S", 10**6).findings
    annotate_java(source, "A.java", found)
    return assess(found[0].rule_id, found[0].evidence)["class"]


UNPROVEN = {
    "empty_key_fallback": body(KEY.format("raw.length == 0 ? new byte[1] : raw")),
    "decoder_with_padding": body(
        "byte[] out = new byte[8]; for (int i = 0; i < raw.length; i++) "
        "out[i] = i < 4 ? raw[i] : 0; " + KEY.format("out")),
    "filled_by_native_method": body("byte[] k = new byte[32]; derive(raw, k); " + KEY.format("k"),
                                    "native void derive(byte[] in, byte[] out);"),
    "digest_into_array": body(
        'MessageDigest d = MessageDigest.getInstance("SHA-256"); d.update(raw); '
        "byte[] k = new byte[32]; d.digest(k, 0, 32); " + KEY.format("k")),
    "empty_default_of_a_secret": body('String s = in == null ? "" : in; '
                                      + KEY.format('(s + "-v1").getBytes()')),
    "random_given_by_the_caller": "class A { Random r; A(Random r) { this.r = r; } void f() { "
                                  "byte[] k = new byte[16]; r.nextBytes(k); "
                                  + KEY.format("k") + " } }",
    "library_decoder_beside_an_own_decode": """class Names { static List<String> decode(int flags) {
        return List.of("A", "B"); } }
        class A { void run(Settings s) { byte[] k = Base64.getDecoder().decode(s.jwt().secret());
        Keys.hmacShaKeyFor(k); } }""",
    "random_or_secure_random": """class A { final Random r; A() { r = new SecureRandom(); }
        A(long seed) { r = new Random(seed); }
        byte[] newKey() { byte[] k = new byte[16]; r.nextBytes(k); return k; } }""",
    "key_bytes_spread_over_the_block": """class A { void run(byte[] secret) {
        byte[] b = new byte[14]; System.arraycopy(secret, 0, b, 0, Math.min(secret.length, 14));
        byte[] m = new byte[8]; m[0] = b[0]; m[1] = (byte) (b[0] << 7 | (b[1] & 0xff) >>> 1);
        new SecretKeySpec(m, "AES"); } }""",
    "copy_of_a_buffer_that_may_be_empty": """class A { byte[] all() {
        return this.buffer != null ? this.buffer.array() : new byte[] {}; }
        void run() { byte[] k = new byte[16]; System.arraycopy(all(), 0, k, 0, 16);
        new SecretKeySpec(k, "AES"); } }""",
    "hex_table_applied_to_a_secret": """class A { static final char[] HEX = {'0', '1', 'f'};
        static char[] hex(byte[] b) { char[] c = new char[b.length * 2];
            for (int i = 0; i < b.length; i++) { c[2 * i] = HEX[(b[i] >> 4) & 15]; c[2 * i + 1] = HEX[b[i] & 15]; }
            return c; }
        void run(byte[] secret, byte[] salt) { new PBEKeySpec(hex(secret), salt, 200000, 256); } }""",
    "public_first_key_of_a_kdf": """class A { static byte[] kdf(byte[] seed) {
        return mac("proto:key".getBytes(), seed); }
        static byte[] mac(byte[] k, byte[] d) { Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(k, "HmacSHA256")); return m.doFinal(d); } }""",
    "letters_drawn_at_random": body(
        "char[] p = new char[8]; for (int i = 0; i < p.length; i++) p[i] = ABC[R.nextInt(3)]; "
        + KEY.format("new String(p).getBytes()"),
        "static final char[] ABC = {'a', 'b', 'c'}; static final SecureRandom R = new SecureRandom();"),
    "words_of_a_phrase": body('List<String> w = new ArrayList<>(); for (char c : in.toCharArray()) '
                              'w.add(String.valueOf(c)); String p = String.join(" ", w); '
                              + KEY.format("p.getBytes()")),
}


@pytest.mark.parametrize("name", UNPROVEN)
def test_value_from_outside_is_not_called_fixed(name: str) -> None:
    assert not [r for r in scan(UNPROVEN[name]) if r[0] in ("KN001", "KN002")]


REACHED = {
    "made_on_first_use": ("""class A { private Cipher c; private final byte[] iv = new byte[16];
        private Cipher cipher(Key k) { if (c == null) { Cipher d = Cipher.getInstance("AES/CBC/PKCS5Padding");
        d.init(1, k, new IvParameterSpec(iv)); c = d; } return c; } }""", "KN003"),
    "lambda": (body(KEY.format("make.get()"), "Supplier<byte[]> make = () -> new byte[16];"),
               "KN001"),
    "method_reference": ("""class A { IntFunction<byte[]> source;
        A() { this(A::zeros); }  A(IntFunction<byte[]> s) { source = s; }
        static byte[] zeros(int n) { return new byte[n]; }
        static A make() { return new A(A::zeros); }
        void run() { new GCMParameterSpec(128, source.apply(12)); } }""", "KN003"),
    "object_that_keeps_its_key": ("""class Signer { private final byte[] key;
        private Signer(byte[] k) { key = k; }
        static Signer random() { byte[] k = new byte[32]; return new Signer(k); }
        byte[] sign(String s) { mac.init(new SecretKeySpec(key, "HmacSHA256")); return null; } }""",
                                  "KN001"),
    "receiver_without_a_written_type": ("""class Box { void seal(byte[] nonce, byte[] text) {
        new GCMParameterSpec(128, nonce); } }
        class Use { Map<String, Box> boxes; void run(String id, byte[] text) {
        boxes.get(id).seal(new byte[12], text); } }""", "KN003"),
    "overload_by_array": ("""class A { static void enc(String a, String n) { }
        static void enc(byte[] a, byte[] n) { new GCMParameterSpec(128, n); }
        void run(byte[] raw) { enc(raw, new byte[12]); } }""", "KN003"),
    "subclass_of_a_key": ("""class MyKey extends SecretKeySpec {
        MyKey(byte[] k) { super(k, "AES"); } }
        class Use { void run() { new MyKey(new byte[16]); } }""", "KN001"),
    "bouncy_castle_nonce": (body("new AEADParameters(new KeyParameter(raw), 128, new byte[12]);"),
                            "KN003"),
    "jwt_library": (body('Keys.hmacShaKeyFor("0123456789".getBytes());'), "KN001"),
    "java_jwt": (body('Algorithm.HMAC256("0123456789");'), "KN001"),
    "scrypt_salt": (body("SCrypt.generate(raw, new byte[16], 16384, 8, 1, 32);"), "KN033"),
    "token_method": ("""class A { String generateResetToken() { Random r = new Random();
        return "" + r.nextInt(999999); }
        void send() { String token = generateResetToken(); } }""", "KN002"),
}


@pytest.mark.parametrize("name", REACHED)
def test_value_is_followed_to_where_it_is_used(name: str) -> None:
    source, rule = REACHED[name]
    assert rule in {r[0] for r in scan(source)}


def test_iv_copied_into_the_header_is_still_the_iv_of_the_cipher() -> None:
    found = scan("""class Out { private final byte[] iv; private final byte[] key;
        Out(byte[] key) { this.key = key; this.iv = new byte[16]; }
        void write(byte[] b) { Cipher c = Cipher.getInstance("AES/CBC/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv)); }
        byte[] header() { byte[] h = new byte[18]; System.arraycopy(iv, 0, h, 2, 16); return h; } }""")
    assert "KN003" in str(found)


def test_return_without_a_value_does_not_stop_the_scan() -> None:
    assert scan("class A { void newKey() { if (x) { return; } new SecretKeySpec(new byte[16], \"AES\"); } }")


def test_split_into_single_characters() -> None:
    assert [rule for rule, _ in scan("""class A { void f() {
        String[] p = "8bytekey".split("");
        Cipher.getInstance("DES"); } }""")] == ["KN031"]


def test_a_shape_that_the_interpreter_cannot_read_costs_one_method(monkeypatch) -> None:
    from keynonce_guard.java import jca

    def broken(self, known):
        raise ValueError("not modelled")
    monkeypatch.setattr(jca._Call, "string", broken)
    result = JavaAnalyzer().analyze([
        ("A.java", """class A { void f() { "x".trim(); Cipher.getInstance("RC4"); }
                                void g() { Cipher.getInstance("DES"); } }"""),
        ("B.java", body('Cipher.getInstance("DES");'))], "S", 10**6)
    assert {f.location.path for f in result.findings} == {"A.java", "B.java"}
    assert result.incomplete == ["A.java:f"]


def test_classes_with_their_own_main_are_all_read() -> None:
    case = """class %s { static void go(String a) { Cipher.getInstance(a); }
        public static void main(String[] a) { go("DES"); } }"""
    assert len(scan(case % "A", case % "B")) == 2


def test_weak_token_is_said_once() -> None:
    assert len(scan(REACHED["token_method"][0])) == 1


def test_unpacking_a_file_is_not_key_extraction() -> None:
    source = """class A { static final byte[] K = {1, 2, 3};
        void extractToPath(String p) { new SecretKeySpec(K, "AES"); } }"""
    assert scan(source) == [("KN001", "KEY_CONSTANT")]


def test_counter_is_not_a_fixed_nonce_and_a_wiped_key_is_not_zero() -> None:
    assert scan("""class A { long sequence; void send() { byte[] n = new byte[12];
        n[11] = (byte) sequence; sequence++; new GCMParameterSpec(128, n); }
        static void run() { new A().send(); } }""") == []
    assert scan("""class Box { private final byte[] key; Box(byte[] k) { key = k.clone(); }
        void seal() { new SecretKeySpec(key, "AES"); }  void close() { Arrays.fill(key, (byte) 0); }
        static void run(byte[] k) { Box b = new Box(k); b.seal(); b.close(); } }""") == []


def test_field_set_by_a_framework_is_not_null() -> None:
    assert scan("""class A { @Value("${jwt.secret}") private String secret;
        Key key() { return Keys.hmacShaKeyFor(Decoders.BASE64.decode(secret)); } }""") == []


def test_generator_that_forgets_to_draw() -> None:
    found = scan("class A { static byte[] generateSalt(int n) { return new byte[n]; } "
                 "static void f() { MessageDigest d; } static byte[] getSalt() { return new byte[8]; } }")
    assert found == [("KN002", "SECURITY_VALUE_CONSTANT")]
    assert scan("class A { byte[] newIv(int n) { byte[] iv = new byte[n]; new Random().nextBytes(iv); "
                "return iv; } String newKey() { return \"name:\"; } }") == [
        ("KN002", "SECURITY_VALUE_FROM_PRNG")]


def test_random_that_is_no_secret_is_silent() -> None:
    assert scan("""class A { int nextDelay() { return new Random().nextInt(100); }
        String generateToken() { SecureRandom r = new SecureRandom(); return "" + r.nextLong(); } }"""
                ) == []


def test_key_written_in_a_demo_is_not_a_key_of_the_library() -> None:
    library = """package a; public class Signer { public static void sign(byte[] key) {
        new SecretKeySpec(key, "HmacSHA256"); } }"""
    tried = library.replace("} }", "} public static void main(String[] a) "
                            """{ sign("try-out".getBytes()); } }""")
    caller = "package a; class B { void f(byte[] k) { Signer.sign(k); } }"
    assert scan(tried, caller) == []
    demo = """package a; class SignerDemo { public static void main(String[] a) {
        Signer.sign("demo-key".getBytes()); } }"""
    files = [("a/Signer.java", library), ("a/SignerDemo.java", demo)]
    assert JavaAnalyzer().analyze(files, "S-t", 1_000_000).findings == []


def test_password_of_a_keystore_in_memory_protects_nothing() -> None:
    source = """class A { void f(KeyStore s, Key k) throws Exception {
      s.setKeyEntry("a", k, "changeit".toCharArray(), null); %s } }"""
    assert _class_of(source % "") == "informational"
    assert _class_of(source % 's.store(out, secret);') != "informational"


def decide(source: str, path: str = "com/shop/util/Tool.java") -> dict[tuple[str, str], str]:
    findings = JavaAnalyzer().analyze([(path, source)], "S-t", 10**6).findings
    annotate_java(source, path, findings)
    return {(f.evidence["reason_codes"][0], f.evidence["function"]):
            assess(f.rule_id, f.evidence)["class"] for f in findings}


PAIR = """class A {
  byte[] seal(SecretKey k, byte[] d) throws Exception {
    Cipher c = Cipher.getInstance("%s"); c.init(Cipher.ENCRYPT_MODE, k%s); return c.doFinal(d); }
  byte[] open(SecretKey k, byte[] d) throws Exception {
    Cipher c = Cipher.getInstance("%s"); c.init(Cipher.DECRYPT_MODE, k%s); return c.doFinal(d); }
}"""


@pytest.mark.parametrize(("algorithm", "extra", "reason"), [
    ("AES", "", "DEFAULT_MODE_IS_ECB"), ("DES/CBC/PKCS5Padding", "", "BROKEN_CIPHER"),
    ("AES/CBC/PKCS5Padding", ", new IvParameterSpec(new byte[16])", "IV_CONSTANT")])
def test_only_the_side_that_encrypts_is_open(algorithm: str, extra: str, reason: str) -> None:
    decided = decide(PAIR % (algorithm, extra, algorithm, extra))
    assert decided[(reason, "seal")] == "unproven"
    assert decided[(reason, "open")] == "informational"


def test_cipher_whose_direction_is_not_known_stays_open() -> None:
    shared = body('Cipher c = Cipher.getInstance("DES"); c.init(mode, key);', "int mode; Key key;")
    assert set(decide(shared).values()) == {"unproven"}
    # the constructor decrypts, but another method uses the same field to encrypt
    field = """class A { Cipher c; Key k;
      A(Key k) throws Exception { c = Cipher.getInstance("DES"); c.init(Cipher.DECRYPT_MODE, k); }
      byte[] seal(byte[] d) throws Exception { c.init(Cipher.ENCRYPT_MODE, k); return c.doFinal(d); }
    }"""
    assert set(decide(field).values()) == {"unproven"}


def test_mode_passed_by_the_caller_is_followed() -> None:
    source = """class A {
      static byte[] run(int mode, Key k, byte[] d) throws Exception {
        Cipher c = Cipher.getInstance("DES"); c.init(mode, k); return c.doFinal(d); }
      static byte[] open(Key k, byte[] d) throws Exception { return run(Cipher.DECRYPT_MODE, k, d); }
      %s }"""
    assert set(decide(source % "").values()) == {"informational"}
    both = "static byte[] seal(Key k, byte[] d) throws Exception { return run(ENCRYPT_MODE, k, d); }"
    assert set(decide(source % both).values()) == {"unproven"}


def test_fixed_key_stays_open_even_when_only_one_method_decrypts() -> None:
    source = body('Cipher c = Cipher.getInstance("AES/GCM/NoPadding");'
                  'c.init(Cipher.DECRYPT_MODE, new SecretKeySpec("k3y".getBytes(), "AES"));',
                  "void seal(Cipher c, Key k) throws Exception { c.init(Cipher.ENCRYPT_MODE, k); }")
    assert decide(source)[("KEY_CONSTANT", "run")] != "informational"


@pytest.mark.parametrize(("entry", "opened"), [
    ('s.setKeyEntry("a", k, p, c);', {"KeyStore.setKeyEntry", "KeyStore.store"}),
    ('s.setCertificateEntry("a", c[0]);', set())])
def test_password_that_only_opens_a_keystore(entry: str, opened: set[str]) -> None:
    source = f"""class A {{ void run(KeyStore s, InputStream in, OutputStream out, Key k,
      Certificate[] c) throws Exception {{ char[] p = "changeit".toCharArray();
        s.load(in, p);
        {entry}
        s.store(out, p); }} }}"""
    findings = JavaAnalyzer().analyze([("A.java", source)], "S", 10**6).findings
    annotate_java(source, "A.java", findings)
    assert {"KeyStore.load", "KeyStore.store"} <= {f.evidence["api"] for f in findings}
    assert {f.evidence["api"] for f in findings
            if assess(f.rule_id, f.evidence)["class"] != "informational"} == opened


def test_value_fixed_by_a_published_protocol_is_only_noted() -> None:
    source = body('Cipher c = Cipher.getInstance("DES/ECB/NoPadding");'
                  "c.init(Cipher.ENCRYPT_MODE, key);", "Key key;")
    assert set(decide(source).values()) == {"unproven"}
    for path in ("com/shop/auth/NtlmClient.java", "org/x/snmp/UsmPrivacy.java"):
        assert set(decide(source, path).values()) == {"informational"}
    assert set(decide(source, "com/pacemaker/util/Tool.java").values()) == {"unproven"}
    fixed = body(KEY.format('"k3y".getBytes()'))  # a name never excuses a hard-coded key
    assert set(decide(fixed, "com/shop/auth/NtlmClient.java").values()) != {"informational"}
    seed = body('Mac m = Mac.getInstance("HmacSHA512");'
                'm.init(new SecretKeySpec("Bitcoin seed".getBytes(), "HmacSHA512"));')
    assert set(decide(seed).values()) == {"informational"}


def test_asking_what_the_platform_supports_encrypts_nothing() -> None:
    source = """class A { boolean %s() throws Exception { Cipher c = Cipher.getInstance("AES");
      c.init(Cipher.ENCRYPT_MODE, k); return c.doFinal(TEXT).length > 0; } Key k; }"""
    assert set(decide(source % "isStrongEncryptionEnabled").values()) == {"informational"}
    assert set(decide(source % "issue").values()) == {"unproven"}


def test_short_but_unbroken_keys_and_salt_are_only_noted() -> None:
    rsa = 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(%d);'
    assert set(decide(body(rsa % 1024)).values()) == {"informational"}
    assert set(decide(body(rsa % 512)).values()) == {"unproven"}
    salt = body("byte[] s = new byte[16]; new Random().nextBytes(s);"
                "new PBEKeySpec(in.toCharArray(), s, 600000, 256);")
    assert set(decide(salt).values()) == {"informational"}


def test_hkdf_without_salt_is_not_a_fixed_key() -> None:
    source = """class %s { byte[] mac(byte[] salt, byte[] ikm) throws Exception {
      Mac mac = Mac.getInstance("HmacSHA256");
      if (salt == null) { mac.init(new SecretKeySpec(new byte[32], "HmacSHA256")); }
      return mac.doFinal(ikm); } }"""
    assert _class_of(source % "Hkdf") == "informational"
    assert scan((source % "A").replace("mac(byte", "hkdfExtract(byte")) == []
    assert _class_of(source % "Other") != "informational"


def test_upload_scans_java_and_python_together(tmp_path: Path) -> None:
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as archive:
        archive.writestr("src/A.java", body('Cipher.getInstance("AES/ECB/NoPadding");'))
        archive.writestr("b.py", "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
                                 "AESGCM(b'0' * 32)\n")
    client = TestClient(create_app(replace(Settings.from_env(), db_path=tmp_path / "d.sqlite")))
    data = client.post("/api/v1/scans", files={"file": ("s.zip", blob.getvalue())}).json()
    assert data["summary"]["file_count"] == 2
    assert {(f["rule_id"], f["location"]["path"]) for f in data["findings"]} == {
        ("KN013", "src/A.java"), ("KN001", "b.py")}
    java = next(f for f in data["findings"] if f["rule_id"] == "KN013")
    fixed = body('Cipher.getInstance("AES/GCM/NoPadding");').encode()
    with zipfile.ZipFile(blob2 := io.BytesIO(), "w") as archive:
        archive.writestr("src/A.java", fixed)
    result = client.post(f"/api/v1/findings/{java['finding_id']}/retest",
                         files={"file": ("s.zip", blob2.getvalue())}).json()
    assert result["finding"]["status"] == "fixed"
    assert client.get("/api/v1/evidence/integrity").json()["valid"] is True


def test_padding_loop_keeps_the_copied_key() -> None:
    # a key copied in, then padded with zeros in a loop, is still the caller's key (JV-3)
    padded = """
import javax.crypto.Cipher; import javax.crypto.spec.SecretKeySpec;
class Box {
  static byte[] pad(byte[] bytes) {
    byte[] result = new byte[16];
    System.arraycopy(bytes, 0, result, 0, bytes.length);
    for (int i = bytes.length; i < result.length; i++) result[i] = 0x00;
    return result;
  }
  static byte[] seal(byte[] key, byte[] data) throws Exception {
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
    c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(pad(key), "AES"));
    return c.doFinal(data);
  }
}
"""
    assert ("KN001", "KEY_CONSTANT") not in scan(padded)
    fixed = padded.replace("new SecretKeySpec(pad(key)", 'new SecretKeySpec(pad("0123456789".getBytes())')
    assert ("KN001", "KEY_CONSTANT") in scan(fixed)


def test_short_gcm_tag() -> None:
    short = body('Cipher c = Cipher.getInstance("AES/GCM/NoPadding"); byte[] iv = new byte[12]; '
                 'new java.security.SecureRandom().nextBytes(iv); '
                 'c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(raw, "AES"), new GCMParameterSpec(32, iv));')
    assert ("KN005", "GCM_TAG_TOO_SHORT") in scan(short)
    assert ("KN005", "GCM_TAG_TOO_SHORT") not in scan(short.replace("GCMParameterSpec(32", "GCMParameterSpec(128"))
