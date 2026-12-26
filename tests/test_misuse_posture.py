"""One-line protocol misuses in source, declared infrastructure, and certificate/key files."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from keynonce_guard.bundle import route
from keynonce_guard.config import Settings
from keynonce_guard.exploitability import LIKELY, assess
from keynonce_guard.ingest import SourceFile
from keynonce_guard.misuse import scan
from keynonce_guard.posture import iac, pki
from keynonce_guard.posture.service import PostureScanService
from keynonce_guard.report import build_report
from keynonce_guard.service import ScanService
from keynonce_guard.storage import EvidenceStore

# (file, unsafe line, the same call made safely)
MISUSES = [
    ("a.py", "r = requests.get(url, verify=False)", "r = requests.get(url, verify=CA_BUNDLE)",
     "REQUESTS_VERIFY_FALSE"),
    ("a.py", "ctx.verify_mode = ssl.CERT_NONE", "ctx.verify_mode = ssl.CERT_REQUIRED", "SSL_CERT_NONE"),
    ("a.py", "ctx.check_hostname = False", "ctx.check_hostname = True", "SSL_CHECK_HOSTNAME_OFF"),
    ("a.py", "ctx = ssl._create_unverified_context()", "ctx = ssl.create_default_context()",
     "SSL_UNVERIFIED_CONTEXT"),
    ("a.py", "c.set_missing_host_key_policy(paramiko.AutoAddPolicy())",
     "c.set_missing_host_key_policy(paramiko.RejectPolicy())", "PARAMIKO_ACCEPTS_ANY_HOST_KEY"),
    ("a.py", "ct = pub.encrypt(m, padding.PKCS1v15())",
     "ct = pub.encrypt(m, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=h, label=None))",
     "RSA_PKCS1V15_ENCRYPTION"),
    ("a.py", "k = rsa.generate_private_key(public_exponent=3, key_size=2048)",
     "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
     "RSA_SMALL_PUBLIC_EXPONENT"),
    ("a.py", "ok = hmac.new(k, body, 'sha256').hexdigest() == sig",
     "ok = hmac.compare_digest(hmac.new(k, body, 'sha256').hexdigest(), sig)",
     "MAC_COMPARED_WITH_EQUALS"),
    ("a.py", "tag = hashlib.sha256(secret_key + body).hexdigest()",
     "tag = hashlib.sha256(body).hexdigest()", "HASH_OF_SECRET_AND_MESSAGE"),
    ("a.py", "out = bytes(b ^ k for b, k in zip(data, cycle(key)))",
     "out = bytes(b ^ k for b, k in zip(data, pad))", "REPEATING_KEY_XOR"),
    ("a.py", "if zlib.crc32(body) != expected: raise ValueError",
     "checksum = zlib.crc32(body)", "CRC_AS_INTEGRITY_CHECK"),
    ("B.java", "public void checkServerTrusted(X509Certificate[] c, String t) {}",
     "public void checkServerTrusted(X509Certificate[] c, String t) { delegate.check(c, t); }",
     "TRUST_MANAGER_ACCEPTS_ALL"),
    ("B.java", "conn.setHostnameVerifier((h, s) -> true);",
     "conn.setHostnameVerifier(HttpsURLConnection.getDefaultHostnameVerifier());",
     "HOSTNAME_VERIFIER_ALWAYS_TRUE"),
    ("B.java", "builder.setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE);",
     "builder.setSSLHostnameVerifier(new DefaultHostnameVerifier());", "HOSTNAME_VERIFIER_ALLOW_ALL"),
    ("B.java", 'Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");',
     'Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");',
     "RSA_PKCS1V15_ENCRYPTION"),
    ("B.java", 'Cipher c = Cipher.getInstance("RSA");', 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");',
     "RSA_PKCS1V15_ENCRYPTION"),
    ("B.java", 'Cipher c = Cipher.getInstance("RSA/ECB/NoPadding");',
     'Cipher c = Cipher.getInstance("RSA/ECB/OAEPPadding");', "RSA_TEXTBOOK"),
    ("B.java", "if (Arrays.equals(mac.doFinal(body), tag)) {}",
     "if (MessageDigest.isEqual(mac.doFinal(body), tag)) {}", "MAC_COMPARED_WITH_EQUALS"),
    ("B.java", "out[i] = (byte) (data[i] ^ key[i % key.length]);",
     "out[i] = (byte) (data[i] ^ pad[i]);", "REPEATING_KEY_XOR"),
    ("c.js", "const agent = new https.Agent({ rejectUnauthorized: false });",
     "const agent = new https.Agent({ rejectUnauthorized: true });", "REJECT_UNAUTHORIZED_FALSE"),
    ("c.js", "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
     "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';", "NODE_TLS_REJECT_UNAUTHORIZED_0"),
    ("c.js", "tls.connect({ host, checkServerIdentity: () => undefined });",
     "tls.connect({ host, checkServerIdentity: tls.checkServerIdentity });",
     "CHECK_SERVER_IDENTITY_SKIPPED"),
    ("c.js", "crypto.publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_PADDING }, buf);",
     "crypto.publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING }, buf);",
     "RSA_PKCS1V15_ENCRYPTION"),
    ("c.js", "if (crypto.createHmac('sha256', k).update(b).digest('hex') === sig) {}",
     "if (crypto.timingSafeEqual(crypto.createHmac('sha256', k).update(b).digest(), sig)) {}",
     "MAC_COMPARED_WITH_EQUALS"),
    ("c.js", "const t = crypto.createHash('sha1').update(secret + body).digest('hex');",
     "const t = crypto.createHash('sha1').update(body).digest('hex');", "HASH_OF_SECRET_AND_MESSAGE"),
    ("c.js", "out += String.fromCharCode(s.charCodeAt(i) ^ key.charCodeAt(i % key.length));",
     "out += String.fromCharCode(s.charCodeAt(i) ^ pad.charCodeAt(i));", "REPEATING_KEY_XOR"),
]


def _reasons(path: str, text: str) -> set[str]:
    return {m.reason for m in scan(path, text)}


@pytest.mark.parametrize(("path", "bad", "good", "reason"), MISUSES)
def test_each_misuse_fires_only_on_the_unsafe_literal(path: str, bad: str, good: str,
                                                      reason: str) -> None:
    assert reason in _reasons(path, bad + "\n")
    assert reason not in _reasons(path, good + "\n")


def test_misuse_in_a_comment_or_docstring_is_silent() -> None:
    assert not _reasons("a.py", '"""requests.get(url, verify=False)"""\n# ctx.check_hostname = False\n')
    assert not _reasons("c.js", "// rejectUnauthorized: false\n/* NODE_TLS_REJECT_UNAUTHORIZED = '0' */\n")
    assert not _reasons("B.java", '// Cipher.getInstance("RSA/ECB/NoPadding")\n')


def test_mac_kept_in_a_variable_is_followed_to_its_comparison() -> None:
    text = ("expected = hmac.new(k, body, 'sha256').hexdigest()\n"
            "if expected != request.headers['X-Sig']:\n    abort(401)\n")
    found = scan("a.py", text)
    assert [(m.line, m.reason) for m in found] == [(2, "MAC_COMPARED_WITH_EQUALS")]
    assert not _reasons("a.py", "ok = hashlib.md5(data).hexdigest() == wanted\n")


def test_unauthenticated_mode_only_when_the_file_has_no_mac() -> None:
    bare = "c = Cipher(algorithms.AES(k), modes.CBC(iv))\n"
    assert "NO_MAC_IN_FILE" in _reasons("a.py", bare)
    assert "NO_MAC_IN_FILE" not in _reasons("a.py", bare + "t = hmac.new(mk, ct, 'sha256')\n")


def test_misuse_finding_is_at_most_likely_and_test_code_is_informational(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "db.sqlite")
    service = ScanService(Settings(tmp_path / "db.sqlite", False, "", "", "", 1), store)
    code = "import requests\nr = requests.get(url, verify=False)\n"
    result = service.scan_sources([SourceFile("app/client.py", code),
                                   SourceFile("tests/test_client.py", code)])
    by_path = {f.location.path: f for f in result.findings if f.rule_id == "KN040"}
    report = build_report(store, result.summary.scan_id, service.settings)
    classes = {f["location"]["path"]: f["exploitability"]["class"] for f in report["findings"]
               if f["rule_id"] == "KN040"}
    assert set(by_path) == {"app/client.py", "tests/test_client.py"}
    assert classes == {"app/client.py": LIKELY, "tests/test_client.py": "informational"}
    record = store.evidence_for_finding(by_path["app/client.py"].finding_id)[0]
    assert record.tool_id == "crypto-misuse-patterns"


TERRAFORM = '''
resource "aws_security_group" "admin" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_instance" "web" {
  iam_instance_profile        = aws_iam_instance_profile.app.name
  associate_public_ip_address = true
  metadata_options { http_tokens = "optional" }
  user_data = <<EOT
export DB_PASSWORD=Sup3rS3cretValue
EOT
}
resource "aws_iam_policy" "deploy" {
  policy = jsonencode({ Statement = [{ Effect = "Allow",
    Action = ["iam:PassRole", "ec2:RunInstances"], Resource = "*" }] })
}
resource "aws_snapshot_create_volume_permission" "share" { account_id = "all" }
resource "aws_ebs_volume" "data" { encrypted = false }
resource "openstack_networking_port_v2" "vip" {
  allowed_address_pairs { ip_address = "0.0.0.0/0" }
}
'''
KUBERNETES = '''apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: {name: default}
spec: {mtls: {mode: PERMISSIVE}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web}
spec:
  template:
    spec:
      containers:
      - name: web
        env:
        - {name: DB_PASSWORD, value: hunter2hunter2}
        - name: API_TOKEN
          valueFrom: {secretKeyRef: {name: api, key: token}}
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: {name: open}
spec: {rules: [{}]}
'''
SAFE = {"0.0.0.0/0": "10.0.0.0/8", '"optional"': '"required"',
        "=Sup3rS3cretValue": "=$(vault kv get -field=pw db)",
        'Resource = "*"': 'Resource = "arn:aws:iam::111122223333:role/app"',
        '"all"': '"111122223333"', "encrypted = false": "encrypted = var.encrypt"}


def test_terraform_risks_and_their_safe_versions() -> None:
    found = {r.reason for r in iac.audit([("main.tf", TERRAFORM)])}
    assert found == {"ADMIN_PORT_OPEN_TO_INTERNET", "PUBLIC_SERVER_ROLE_KEYS_VIA_METADATA_V1",
                     "SECRET_IN_USER_DATA", "PASSROLE_PRIVILEGE_ESCALATION",
                     "SNAPSHOT_SHARED_WITH_EVERYONE", "STORAGE_NOT_ENCRYPTED",
                     "PORT_ANTI_SPOOFING_DISABLED"}
    safe = TERRAFORM
    for old, new in SAFE.items():
        safe = safe.replace(old, new)
    assert iac.audit([("main.tf", safe)]) == []


def test_kubernetes_and_istio_risks_and_their_safe_versions() -> None:
    found = {r.reason for r in iac.audit([("k8s.yaml", KUBERNETES)])}
    assert found == {"MESH_ACCEPTS_PLAINTEXT", "SECRET_IN_CONTAINER_ENV",
                     "MESH_POLICY_ALLOWS_ANY_CALLER"}
    safe = KUBERNETES.replace("PERMISSIVE", "STRICT").replace("value: hunter2hunter2",
                                                              "value: $(PASSWORD)")
    safe = safe.replace("rules: [{}]", "rules: [{from: [{source: {principals: [a]}}]}]")
    assert iac.audit([("k8s.yaml", safe)]) == []


def test_unknown_values_and_broken_files_are_silent() -> None:
    assert iac.audit([("v.tf", 'resource "aws_ebs_volume" "d" { encrypted = var.x }\n')]) == []
    assert iac.audit([("x.tf", "resource {{{ broken"), ("y.yaml", "a: [unclosed\n")]) == []


NOW = datetime(2026, 12, 26, tzinfo=UTC)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(cn, key, issuer, issuer_key, *, ca=False, days=90, start=1, san=True, serial=None):
    builder = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(issuer))
               .public_key(key.public_key()).serial_number(serial or x509.random_serial_number())
               .not_valid_before(NOW - timedelta(days=start))
               .not_valid_after(NOW - timedelta(days=start) + timedelta(days=days))
               .add_extension(x509.BasicConstraints(ca, None), critical=True))
    if not ca:
        builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                                        critical=False)
        if san:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]),
                                            critical=False)
    return builder.sign(issuer_key, hashes.SHA256()).public_bytes(ser.Encoding.PEM)


def test_certificate_chain_checks() -> None:
    root, leaf, other = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
    crl = (x509.CertificateRevocationListBuilder().issuer_name(_name("Root"))
           .last_update(NOW - timedelta(days=40)).next_update(NOW - timedelta(days=10))
           .add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(77)
                                    .revocation_date(NOW - timedelta(days=41)).build())
           .sign(root, hashes.SHA256()).public_bytes(ser.Encoding.PEM))
    csr = (x509.CertificateSigningRequestBuilder().subject_name(_name("q"))
           .add_extension(x509.BasicConstraints(True, None), critical=True)
           .sign(other, hashes.SHA256()).public_bytes(ser.Encoding.PEM))
    files = [("root.pem", _cert("Root", root, "Root", root, ca=True, days=3650)),
             ("ok.pem", _cert("ok", leaf, "Root", root)),
             ("expired.pem", _cert("e", leaf, "Root", root, start=100)),
             ("nosan.pem", _cert("n", leaf, "Root", root, san=False)),
             ("forged.pem", _cert("f", leaf, "Root", other)),
             ("long.pem", _cert("g", leaf, "Root", root, days=2000)),
             ("byleaf.pem", _cert("b", other, "ok", leaf)),
             ("revoked.pem", _cert("v", leaf, "Root", root, serial=77)),
             ("root.crl", crl), ("q.csr", csr),
             ("k.key", other.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                           ser.NoEncryption()))]
    found = {(r.path, r.reason) for r in pki.audit(files, NOW)}
    assert found == {("expired.pem", "CERT_EXPIRED"), ("nosan.pem", "CERT_SERVER_WITHOUT_SAN"),
                     ("forged.pem", "CERT_SIGNATURE_DOES_NOT_MATCH_ISSUER"),
                     ("long.pem", "CERT_LEAF_LIFETIME_LONG"), ("byleaf.pem", "CERT_ISSUED_BY_NON_CA"),
                     ("revoked.pem", "CERT_REVOKED"), ("root.crl", "CRL_OUT_OF_DATE"),
                     ("q.csr", "CSR_ASKS_FOR_CA"), ("k.key", "PRIVATE_KEY_FILE_UNENCRYPTED")}


def _pem(n: int, e: int = 65537) -> bytes:
    return rsa.RSAPublicNumbers(e, n).public_key().public_bytes(
        ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)


# fixed primes so the test does not depend on a prime generator
P1 = 2**1279 - 1          # Mersenne prime
P2 = 2**2203 - 1          # Mersenne prime
P3 = 2**2281 - 1          # Mersenne prime
CLOSE_P, CLOSE_Q = 2**521 - 1, 2**521 - 1  # Fermat finds p = q at once


def test_rsa_keys_that_factor_are_proven_and_sound_keys_are_silent() -> None:
    sound = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    files = [("shared1.pem", _pem(P1 * P2)), ("shared2.pem", _pem(P1 * P3)),
             ("close.pem", _pem(CLOSE_P * CLOSE_Q)), ("small.pem", _pem(65521 * P2)),
             ("e3.pem", _pem(sound.public_numbers().n, 3)),
             ("sound.pem", sound.public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))]
    found = {(r.path, r.reason) for r in pki.audit(files, NOW)}
    assert found == {("shared1.pem", "RSA_MODULUS_FACTORED"), ("shared2.pem", "RSA_MODULUS_FACTORED"),
                     ("close.pem", "RSA_MODULUS_FACTORED"), ("small.pem", "RSA_MODULUS_FACTORED"),
                     ("e3.pem", "RSA_EXPONENT_SMALL")}
    assert all(str(P1) not in r.detail for r in pki.audit(files, NOW))  # no factor is stored


def test_posture_scan_routes_classes_and_reports(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "db.sqlite")
    settings = Settings(tmp_path / "db.sqlite", False, "", "", "", 1)
    assert route("infra/main.tf", TERRAFORM.encode()) == "posture"
    assert route("k8s/web.yaml", KUBERNETES.encode()) == "posture"
    assert route("certs/close.pem", _pem(CLOSE_P * CLOSE_Q)) == "posture"
    assert route("notes.yaml", b"a: 1\n") != "posture"
    service = PostureScanService(settings, store, now=NOW)
    result = service.scan_uploads([("infra/main.tf", TERRAFORM.encode()),
                                   ("examples/demo.tf", TERRAFORM.encode()),
                                   ("certs/close.pem", _pem(CLOSE_P * CLOSE_Q))])
    report = build_report(store, result.summary.scan_id, settings)
    rules = {f["rule_id"] for f in report["findings"]}
    assert {"KN045", "KN046", "KN047", "KN048", "KN051"} <= rules
    classes = {(f["location"]["path"], f["exploitability"]["class"]) for f in report["findings"]}
    assert ("infra/main.tf", "likely") in classes and ("certs/close.pem", "likely") in classes
    assert {c for p, c in classes if p.startswith("examples/")} == {"informational"}
    assert report["scan"]["kind"] == "posture"


def test_every_reason_has_a_decision() -> None:
    from keynonce_guard.exploitability import BY_MISUSE
    from keynonce_guard.misuse import PATTERNS

    reasons = {r for rows in PATTERNS.values() for _, r, _ in rows} | {"NO_MAC_IN_FILE"}
    assert reasons <= set(BY_MISUSE)
    sample = assess("KN051", {"reason_codes": ["RSA_MODULUS_FACTORED"],
                              "facts": {"code": "product", "does": []}})
    assert sample["class"] == LIKELY and "p·q = n" in sample["basis"]


def test_a_setting_written_only_under_an_option_is_the_callers_choice(tmp_path: Path) -> None:
    text = ("def connect(verify):\n    ctx = ssl.create_default_context()\n    if not verify:\n"
            "        ctx.verify_mode = ssl.CERT_NONE\n    return ctx\n")
    found = scan("lib.py", text)
    assert [(m.reason, m.guarded) for m in found] == [("SSL_CERT_NONE", "if not verify:")]
    fixed = scan("lib.py", "ctx = ssl.create_default_context()\nctx.verify_mode = ssl.CERT_NONE\n")
    assert fixed[0].guarded == ""
    js = scan("c.js", "if (opts.insecure) {\n  agent = new https.Agent({ rejectUnauthorized: false });\n}\n")
    assert js[0].guarded.startswith("if (opts.insecure)")
    evidence = {"reason_codes": ["SSL_CERT_NONE"], "runs_only_when": "if not verify:",
                "facts": {"code": "product", "does": []}}
    assert assess("KN040", evidence)["class"] == "unproven"
    assert assess("KN040", {**evidence, "runs_only_when": ""})["class"] == LIKELY
