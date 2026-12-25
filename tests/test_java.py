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


def test_password_of_a_keystore_in_memory_protects_nothing() -> None:
    source = """class A { void f(KeyStore s, Key k) throws Exception {
      s.setKeyEntry("a", k, "changeit".toCharArray(), null); %s } }"""
    assert _class_of(source % "") == "informational"
    assert _class_of(source % 's.store(out, secret);') != "informational"


def test_hkdf_without_salt_is_not_a_fixed_key() -> None:
    source = """class %s { byte[] extract(byte[] salt, byte[] ikm) throws Exception {
      Mac mac = Mac.getInstance("HmacSHA256");
      if (salt == null) { mac.init(new SecretKeySpec(new byte[32], "HmacSHA256")); }
      return mac.doFinal(ikm); } }"""
    assert _class_of(source % "Hkdf") == "informational"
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
