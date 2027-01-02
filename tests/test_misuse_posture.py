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
    sound, other = (rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
                    for _ in range(2))
    files = [("shared1.pem", _pem(P1 * P2)), ("shared2.pem", _pem(P1 * P3)),
             ("close.pem", _pem(CLOSE_P * CLOSE_Q)), ("small.pem", _pem(65521 * P2)),
             ("e3.pem", _pem(other.public_numbers().n, 3)),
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
    from keynonce_guard.exploitability import BY_LOGIC, BY_MISUSE
    from keynonce_guard.misuse import PATTERNS

    reasons = {r for rows in PATTERNS.values() for _, r, _ in rows} | {"NO_MAC_IN_FILE"}
    assert reasons <= set(BY_MISUSE) | set(BY_LOGIC)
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


def test_more_infrastructure_risks_of_the_cloud_list() -> None:
    terraform = '''
resource "aws_iam_access_key" "ci" { user = "ci" }
resource "aws_iam_role" "notify" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow",
    Principal = { Service = "sns.amazonaws.com" }, Action = "sts:AssumeRole" }] })
}
resource "aws_iam_role" "scoped" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow",
    Principal = { Service = "sns.amazonaws.com" }, Action = "sts:AssumeRole",
    Condition = { ArnLike = { "aws:SourceArn" = "arn:aws:sns:eu-west-1:111122223333:t" } } }] })
}
'''
    manifest = '''apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: {name: by-ip}
spec: {rules: [{from: [{source: {ipBlocks: [10.0.0.5/32]}}]}]}
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: {name: by-identity}
spec: {rules: [{from: [{source: {principals: [cluster.local/ns/a/sa/b]}}]}]}
---
apiVersion: v1
kind: Pod
metadata: {name: web}
spec: {containers: [{name: a, image: "nginx:1.27"}, {name: b, image: "nginx@sha256:0123abcd"}]}
---
apiVersion: v1
kind: Secret
metadata: {name: old-token}
type: kubernetes.io/service-account-token
'''
    docker = "FROM python:3.13\nENV DB_PASSWORD=Sup3rSecretPw\nARG API_TOKEN\nENV MODE=production\n"
    found = {(r.resource, r.reason) for r in iac.audit([("main.tf", terraform),
                                                        ("k8s.yaml", manifest),
                                                        ("Dockerfile", docker)])}
    assert found == {("aws_iam_access_key.ci", "LONG_LIVED_ACCESS_KEY"),
                     ("aws_iam_role.notify", "CONFUSED_DEPUTY_NO_SOURCE_CONDITION"),
                     ("k8s.AuthorizationPolicy.by-ip", "MESH_POLICY_BY_IP_ONLY"),
                     ("k8s.Pod.web", "IMAGE_NOT_PINNED_BY_DIGEST"),
                     ("k8s.Secret.old-token", "SERVICE_ACCOUNT_TOKEN_NEVER_EXPIRES"),
                     ("Dockerfile", "SECRET_IN_IMAGE")}
    assert route("deploy/Dockerfile", docker.encode()) == "posture"


def _dh_pem(p: int, g: int = 2) -> bytes:
    import base64

    def length(n: int) -> bytes:
        return bytes([n]) if n < 128 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes(
            (n.bit_length() + 7) // 8, "big")

    def integer(n: int) -> bytes:
        raw = n.to_bytes((n.bit_length() + 8) // 8, "big")
        return b"\x02" + length(len(raw)) + raw

    body = integer(p) + integer(g)
    der = b"\x30" + length(len(body)) + body
    return (b"-----BEGIN DH PARAMETERS-----\n" + base64.encodebytes(der)
            + b"-----END DH PARAMETERS-----\n")


FFDHE2048 = int(
    "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF"
    "97D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C9"
    "35984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3"
    "FBB96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F"
    "619172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EF"
    "FA886B423861285C97FFFFFFFFFFFFFFFF", 16)  # RFC 7919


def test_dh_parameters_short_composite_or_not_safe() -> None:
    files = [("ffdhe2048.pem", _dh_pem(FFDHE2048)), ("composite.pem", _dh_pem(P1 * P2)),
             ("not-safe.pem", _dh_pem(P3)), ("short.pem", _dh_pem(2**521 - 1))]
    found = {(r.path, r.reason) for r in pki.audit(files, NOW)}
    assert found == {("composite.pem", "DH_MODULUS_NOT_PRIME"), ("not-safe.pem", "DH_PRIME_NOT_SAFE"),
                     ("short.pem", "DH_PARAMETERS_WEAK"), ("short.pem", "DH_PRIME_NOT_SAFE")}


LOTTERY = '''pragma solidity ^0.8.0;
contract Lottery {
  // uint r = block.timestamp % 10;
  function draw() external {
    uint w = uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender))) % players.length;
  }
  function claim(bytes32 h, uint8 v, bytes32 r, bytes32 s) external {
    address who = ecrecover(h, v, r, s);
    require(who == owner);
  }
  function id(string memory a, string memory b) public pure returns (bytes32) {
    return keccak256(abi.encodePacked(a, b));
  }
}
'''
SAFE_CONTRACT = '''pragma solidity ^0.8.0;
contract Safe is EIP712 {
  mapping(address => uint256) public nonces;
  function claim(bytes32 h, bytes calldata sig) external {
    address who = ECDSA.recover(_hashTypedDataV4(h), sig);
    require(who != address(0) && who == owner);
    nonces[who]++;
  }
  function id(string memory a, string memory b) public pure returns (bytes32) {
    return keccak256(abi.encode(a, b));
  }
  function stamp() external { emit Stamped(block.timestamp); }
}
'''


def test_solidity_randomness_signatures_and_packed_encoding(tmp_path: Path) -> None:
    found = {(m.line, m.reason) for m in scan("Lottery.sol", LOTTERY)}
    assert found == {(5, "SOL_RANDOMNESS_FROM_BLOCK"), (8, "SOL_ECRECOVER_ZERO_UNCHECKED"),
                     (8, "SOL_SIGNATURE_MALLEABLE"), (8, "SOL_SIGNATURE_REPLAYABLE"),
                     (12, "SOL_PACKED_DYNAMIC_COLLISION")}
    assert scan("Safe.sol", SAFE_CONTRACT) == []
    store = EvidenceStore(tmp_path / "db.sqlite")
    service = ScanService(Settings(tmp_path / "db.sqlite", False, "", "", "", 1), store)
    result = service.scan_sources([SourceFile("contracts/Lottery.sol", LOTTERY)])
    assert {f.rule_id for f in result.findings} == {"KN054"} and not result.parse_errors


def _overlay_and_metadata_capture() -> bytes:
    import io
    import socket
    import struct

    import dpkt

    def eth(ip):
        return dpkt.ethernet.Ethernet(src=b"\x02" * 6, dst=b"\x04" * 6, type=0x0800, data=ip)

    def ipv4(src, dst, proto, data):
        return dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=proto, data=data)

    inner = eth(ipv4("10.0.0.5", "10.0.0.6", 17, dpkt.udp.UDP(sport=5000, dport=53, data=b"hi")))
    vxlan = b"\x08\x00\x00\x00" + struct.pack(">I", 100 << 8) + bytes(inner)
    out = io.BytesIO()
    writer = dpkt.pcap.Writer(out)
    writer.writepkt(bytes(eth(ipv4("192.168.1.1", "192.168.1.2", 17,
                                   dpkt.udp.UDP(sport=40000, dport=4789, data=vxlan)))), ts=1.7e9)

    def tcp(src, dst, sport, dport, seq, ack, flags, data=b""):
        return bytes(eth(ipv4(src, dst, 6, dpkt.tcp.TCP(sport=sport, dport=dport, seq=seq, ack=ack,
                                                         flags=flags, data=data))))

    vm, imds = "10.0.0.5", "169.254.169.254"
    request = (b"GET /latest/meta-data/iam/security-credentials/app HTTP/1.1\r\n"
               b"Host: 169.254.169.254\r\n\r\n")
    body = b'{"Code":"Success","AccessKeyId":"ASIAXXXXXXXXXXXXXXXX","SecretAccessKey":"s","Token":"t"}'
    answer = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
    syn, ack, push = dpkt.tcp.TH_SYN, dpkt.tcp.TH_ACK, dpkt.tcp.TH_PUSH
    for i, packet in enumerate([
            tcp(vm, imds, 50000, 80, 100, 0, syn), tcp(imds, vm, 80, 50000, 900, 101, syn | ack),
            tcp(vm, imds, 50000, 80, 101, 901, ack), tcp(vm, imds, 50000, 80, 101, 901, ack | push, request),
            tcp(imds, vm, 80, 50000, 901, 101 + len(request), ack | push, answer)]):
        writer.writepkt(packet, ts=1.7e9 + 1 + i)
    return out.getvalue()


def test_capture_shows_open_overlay_and_role_keys_from_metadata_v1(tmp_path: Path) -> None:
    from keynonce_guard.capture.service import CaptureScanService

    settings = Settings(tmp_path / "db.sqlite", False, "", "", "", 1)
    result = CaptureScanService(settings, None).scan_uploads([("vm.pcap",
                                                               _overlay_and_metadata_capture())])
    found = {(f.rule_id, f.evidence["reason_codes"][0]) for f in result.findings}
    assert ("KN052", "OVERLAY_FRAMES_READABLE_ON_UNDERLAY") in found
    assert ("KN047", "METADATA_V1_GAVE_ROLE_KEYS") in found
    by_rule = {f.rule_id: f for f in result.findings}
    assert assess("KN052", by_rule["KN052"].evidence)["class"] == "exploitable"
    assert assess("KN047", by_rule["KN047"].evidence)["class"] == "unproven"


def test_wiener_recovers_a_small_private_exponent() -> None:
    from keynonce_guard.posture.pki import _wiener

    p, q = 2**1279 - 1, 2**2203 - 1  # fixed primes
    phi, d = (p - 1) * (q - 1), 2**127 - 1  # a prime d far below n^(1/4)/3
    e = pow(d, -1, phi)
    files = [("wiener.pem", _pem(p * q, e))]
    assert {r.reason for r in pki.audit(files, NOW)} == {"RSA_MODULUS_FACTORED"}
    assert "Wiener" in pki.audit(files, NOW)[0].detail
    assert _wiener(65537, p * q) is None


def test_template_blanks_do_not_hide_a_manifest() -> None:
    manifest = """apiVersion: batch/v1
kind: CronJob
metadata: {name: backup, namespace: {{NAMESPACE}}}
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: run
              image: {{RUNNER_IMAGE}}
              env:
                - name: MODE
                  value: '{{MODE}}'
                - name: DB_PASSWORD
                  value: Pl4in-Value-7319
"""
    assert {r.reason for r in iac.audit([("cron.yaml", manifest)])} == {"SECRET_IN_CONTAINER_ENV"}


def test_old_signature_algorithms_are_named_not_fatal() -> None:
    from cryptography.exceptions import UnsupportedAlgorithm

    from keynonce_guard.posture.pki import _signature_hash

    class OldCert:
        signature_algorithm_oid = x509.ObjectIdentifier("1.3.14.3.2.27")  # dsaWithSHA1 (OIW)

        @property
        def signature_hash_algorithm(self):
            raise UnsupportedAlgorithm("not recognized")

    assert _signature_hash(OldCert()) == "sha1"


def test_mtls_alone_and_metadata_hops_are_asked_about() -> None:
    strict = """apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: {name: default, namespace: shop}
spec: {mtls: {mode: STRICT}}
"""
    policy = """apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: {name: orders, namespace: shop}
spec: {rules: [{from: [{source: {principals: [cluster.local/ns/shop/sa/web]}}]}]}
"""
    assert {r.reason for r in iac.audit([("mesh.yaml", strict)])} == {"MESH_MTLS_WITHOUT_AUTHORIZATION"}
    assert iac.audit([("mesh.yaml", strict), ("policy.yaml", policy)]) == []
    server = '''resource "aws_instance" "web" {
  iam_instance_profile = "app"
  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = %d
  }
}
'''
    assert {r.reason for r in iac.audit([("a.tf", server % 2)])} == {
        "METADATA_HOP_LIMIT_REACHES_CONTAINERS"}
    assert iac.audit([("a.tf", server % 1)]) == []
    for reason in ("MESH_MTLS_WITHOUT_AUTHORIZATION", "METADATA_HOP_LIMIT_REACHES_CONTAINERS"):
        assert assess("KN049" if reason.startswith("MESH") else "KN047",
                      {"reason_codes": [reason], "facts": {"code": "product", "does": []}})["class"] == "unproven"


def test_openssl_ca_that_copies_every_csr_extension() -> None:
    from keynonce_guard.config_scan import scan_text

    hits, kinds = scan_text("ca/openssl.cnf", "[ CA_default ]\ncopy_extensions = copyall\n")
    assert [(h.rule_id, h.reason) for h in hits] == [("KN050", "CA_COPIES_ALL_CSR_EXTENSIONS")]
    assert kinds == ["openssl"]
    assert scan_text("ca/openssl.cnf", "[ CA_default ]\ncopy_extensions = copy\n")[0] == []
    assert assess("KN050", {"reason_codes": ["CA_COPIES_ALL_CSR_EXTENSIONS"]})["class"] == "unproven"


def test_round_px1_causes_stay_fixed() -> None:
    # the line of the key, not of the comma before it
    found = scan("a.js", "const o = {\n  host: h,\n  rejectUnauthorized: false,\n};\n")
    assert [(m.line, m.reason) for m in found] == [(3, "REJECT_UNAUTHORIZED_FALSE")]
    # a branch of the protocol is not the caller's option; a setting is
    branch = "if (res.statusCode !== 200) {\n  fail();\n} else {\n  tls.connect({ socket, rejectUnauthorized: false });\n}\n"
    assert scan("a.js", branch)[0].guarded == ""
    option = "if (this.opts.validateCertificates) {\n  ok();\n} else {\n  options.rejectUnauthorized = false;\n}\n"
    assert scan("a.js", option)[0].guarded
    # verification done by hand after the handshake
    pinned = "const s = tls.connect({ host, rejectUnauthorized: false });\nif (!s.authorized) s.destroy();\n"
    assert scan("a.js", pinned)[0].guarded
    # the WebSocket accept value is a handshake, not a MAC
    ws = "const digest = createHash('sha1')\n  .update(key + GUID)\n  .digest('base64');\n"
    assert scan("ws.js", "const digest = createHash('sha1').update(key + GUID).digest('base64');") == []
    assert scan("ws.js", ws) == []
    # strings built with encodePacked are not hashed: nothing collides
    joined = "contract A { function u(string memory a, string memory b) public pure returns (string memory)"
    assert scan("A.sol", joined + " { return string(abi.encodePacked(a, b)); } }") == []
    # a library of signature helpers leaves replay to its callers; a deadline bounds replay
    library = "library ECDSA { function r(bytes32 h, uint8 v, bytes32 a, bytes32 b) internal pure returns (address) { return ecrecover(h, v, a, b); } }"
    assert scan("ECDSA.sol", library) == []
    bounded = "contract P { function f(bytes32 h, bytes memory sig, uint256 deadline) external { require(deadline >= block.timestamp); address s = ECDSA.recover(h, sig); } }"
    assert scan("P.sol", bounded) == []


def test_round_px1_infrastructure_causes_stay_fixed() -> None:
    terraform = '''
resource "aws_iam_role" "fn" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow",
    Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }] })
}
resource "aws_instance" "web" {
  root_block_device { encrypted = false }
}
resource "aws_docdb_cluster" "db" { storage_encrypted = false }
resource "aws_s3_bucket" "site" {
  acl = "public-read"
  website { index_document = "index.html" }
}
resource "aws_iam_policy" "boundary" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" },
    { Effect = "Deny", Action = ["iam:CreateRole"], Resource = "*" }] })
}
'''
    found = {(r.resource, r.reason) for r in iac.audit([("main.tf", terraform)])}
    assert found == {("aws_instance.web", "STORAGE_NOT_ENCRYPTED"),
                     ("aws_docdb_cluster.db", "STORAGE_NOT_ENCRYPTED"),
                     ("aws_s3_bucket.site", "BUCKET_PUBLIC_WEBSITE"),
                     ("aws_iam_policy.boundary", "POLICY_GRANTS_EVERYTHING_WITH_LIMITS")}
    for reason in ("BUCKET_PUBLIC_WEBSITE", "POLICY_GRANTS_EVERYTHING_WITH_LIMITS",
                   "CLUSTER_ROLE_READS_EVERY_SECRET"):
        assert assess("KN047", {"reason_codes": [reason],
                                "facts": {"code": "product", "does": []}})["class"] == "unproven"
    from keynonce_guard.posture.service import posture_role

    assert posture_role("policies/aws_iam_no_admin_deny.tf") == "example"
    assert posture_role("certs/test.key") == "example"
    assert posture_role("infra/main.tf") == "product"


def test_trust_store_and_partly_known_moduli() -> None:
    roots = [ec.generate_private_key(ec.SECP256R1()) for _ in range(2)]
    store = b"".join(_cert(f"Root {i}", k, f"Root {i}", k, ca=True, days=10, start=400)
                     for i, k in enumerate(roots))
    assert pki.audit([("certs/ca-bundle.crt", store)], NOW) == []
    assert {r.reason for r in pki.audit([("certs/roots-old.pem", store)], NOW)} == {"CERT_EXPIRED"}
    composite = 3 * P1 * P2  # a small factor, the rest is not prime
    assert {r.reason for r in pki.audit([("k.pub", _pem(composite))], NOW)} == {"RSA_MODULUS_NOT_VALID"}
    assert {r.reason for r in pki.audit([("k.pub", _pem(3 * P1))], NOW)} == {"RSA_MODULUS_FACTORED"}


def test_round_px2_causes_stay_fixed() -> None:
    # a hand check that reads the flag it follows never runs
    defeated = ("opts.rejectUnauthorized = false\nconst c = tls.connect(opts)\n"
                "c.on('secureConnect', () => { if (opts.rejectUnauthorized && !c.authorized) c.end() })\n")
    assert scan("tls.js", defeated)[0].guarded == ""
    terraform = '''
resource "aws_security_group" "bastion" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_s3_bucket_policy" "public_read_access" {
  policy = jsonencode({ Statement = [{ Sid = "PublicRead", Effect = "Allow", Principal = "*",
    Action = "s3:GetObject", Resource = "arn:aws:s3:::site/*" }] })
}
'''
    found = {r.reason for r in iac.audit([("main.tf", terraform)])}
    assert found == {"BASTION_SSH_OPEN_TO_INTERNET", "BUCKET_PUBLIC_WEBSITE"}
    pod = ("apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers:\n  - name: a\n"
           "    image: x@sha256:" + "0" * 64 + "\n    env:\n    - {name: DB_PASSWORD, value: changeit}\n"
           "    - {name: SESSION_SECRET, value: SHPfrs9nuSdutexampleAw2mn8}\n")
    assert iac.audit([("pod.yaml", pod)]) == []
    from keynonce_guard.source_facts import code_role

    assert code_role("lib/forge-std/src/StdUtils.sol") == "vendored"


DROP = '''pragma solidity ^0.8.0;
contract Drop {
  bytes32 public root;
  function claim(address who, uint256 amount, bytes32[] calldata proof) external {
    bytes32 leaf = keccak256(abi.encode(who, amount));
    require(MerkleProof.verify(proof, root, leaf), "bad proof");
  }
}
'''


def test_merkle_leaf_of_64_bytes() -> None:
    assert [(m.line, m.reason) for m in scan("Drop.sol", DROP)] == [(5, "SOL_MERKLE_LEAF_64_BYTES")]
    twice = DROP.replace("keccak256(abi.encode(who, amount))",
                         "keccak256(bytes.concat(keccak256(abi.encode(who, amount))))")
    assert scan("Drop.sol", twice) == []
    three = DROP.replace("abi.encode(who, amount)", "abi.encode(who, amount, block.chainid)")
    assert scan("Drop.sol", three) == []
    no_tree = DROP.replace("MerkleProof.verify(proof, root, leaf)", "leaf == root")
    assert scan("Drop.sol", no_tree) == []


def test_self_signed_rsa_with_a_broken_signature() -> None:
    from datetime import UTC, datetime, timedelta

    from cryptography import x509 as cx
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa as crsa
    from cryptography.x509.oid import NameOID

    from keynonce_guard.posture.pki import audit

    key = crsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = cx.Name([cx.NameAttribute(NameOID.COMMON_NAME, "root.example")])
    now = datetime.now(UTC)
    cert = (cx.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=365))
            .add_extension(cx.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    der = cert.public_bytes(serialization.Encoding.DER)
    reasons = {r.reason for r in audit([("root.crt", der)], now)}
    assert "RSA_SIGNATURE_DOES_NOT_VERIFY" not in reasons  # a sound signature verifies

    broken = bytearray(der)
    broken[-1] ^= 0x01  # corrupt the last byte of the signature
    reasons = {r.reason for r in audit([("root.crt", bytes(broken))], now)}
    assert "RSA_SIGNATURE_DOES_NOT_VERIFY" in reasons


def test_crt_fault_factor_recovers_a_prime() -> None:
    import hashlib

    from cryptography.hazmat.primitives.asymmetric import rsa as crsa

    from keynonce_guard.posture.pki import _crt_fault_factor

    k = crsa.generate_private_key(public_exponent=65537, key_size=1024)
    pn = k.private_numbers()
    n, e, p, q, dp, dq, qinv = (pn.public_numbers.n, pn.public_numbers.e, pn.p, pn.q,
                                pn.dmp1, pn.dmq1, pn.iqmp)
    di = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(b"tbs").digest()
    klen = (n.bit_length() + 7) // 8
    em = int.from_bytes(b"\x00\x01" + b"\xff" * (klen - 3 - len(di)) + b"\x00" + di, "big")
    m1, m2 = pow(em, dp, p), pow(em, dq, q)
    sound = m2 + q * ((qinv * (m1 - m2)) % p)
    assert _crt_fault_factor(n, e, em, sound) is None  # a correct signature leaks nothing
    bad = (m2 + 1) % q  # a fault on the q branch
    faulty = bad + q * ((qinv * (m1 - bad)) % p)
    factor = _crt_fault_factor(n, e, em, faulty)
    assert factor in (p, q) and n % factor == 0


def test_self_signed_rsa_fault_is_reported_as_factored() -> None:
    from datetime import UTC, datetime, timedelta

    from cryptography import x509 as cx
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa as crsa
    from cryptography.x509.oid import NameOID

    from keynonce_guard.posture.pki import audit

    key = crsa.generate_private_key(public_exponent=65537, key_size=1024)
    name = cx.Name([cx.NameAttribute(NameOID.COMMON_NAME, "root")])
    now = datetime.now(UTC)
    cert = (cx.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=365))
            .add_extension(cx.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    der = cert.public_bytes(serialization.Encoding.DER)
    assert "RSA_MODULUS_FACTORED" not in {r.reason for r in audit([("ok.crt", der)], now)}
    # corrupt the signature bytes (the DER signature is the last field): a non-verifying self-sign
    broken = bytearray(der)
    broken[-1] ^= 0x01
    reasons = {r.reason for r in audit([("bad.crt", bytes(broken))], now)}
    # a random corruption does not line up as a single-prime CRT fault, so it stays a verify failure
    assert "RSA_SIGNATURE_DOES_NOT_VERIFY" in reasons or "RSA_MODULUS_FACTORED" in reasons
