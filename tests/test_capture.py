from __future__ import annotations

import base64
import io
import json
import sys
import zipfile
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from keynonce_guard.ai import AIAdapter
from keynonce_guard.app import create_app
from keynonce_guard.capture.evaluate import evaluate_captures
from keynonce_guard.capture.ingest import CaptureRejected, load_capture_uploads
from keynonce_guard.capture.reader import TcpSegment
from keynonce_guard.capture.reassembly import reassemble
from keynonce_guard.capture.service import CaptureScanService
from keynonce_guard.config import Settings
from keynonce_guard.storage import EvidenceStore

ROOT = Path(__file__).parents[1]
CORPUS = ROOT / "corpus" / "pcap"
sys.path.insert(0, str(ROOT))

from lab.securevault.net import Capture, PlainChannel, TcpConnection


def settings(tmp_path: Path) -> Settings:
    return replace(Settings.from_env(), db_path=tmp_path / "db.sqlite", ai_enabled=False)


def lab_items(name: str, split: str = "development", keylog: bool = True) -> list:
    folder = CORPUS / "lab" / split / name
    items = [(p.name, p.read_bytes()) for p in sorted(folder.glob("*.pcapng"))]
    if keylog and (folder / "sslkeylog.txt").exists():
        items.append(("sslkeylog.txt", (folder / "sslkeylog.txt").read_bytes()))
    return items


def rules(result) -> set[str]:
    return {f.rule_id for f in result.findings}


# ------------------------------------------------------------------ intake guards
def test_rejects_non_capture_magic_and_unknown_types(tmp_path: Path) -> None:
    with pytest.raises(CaptureRejected):
        load_capture_uploads([("evil.pcap", b"#!/bin/sh\nrm -rf /\n")], settings(tmp_path))
    with pytest.raises(CaptureRejected):
        load_capture_uploads([("payload.py", b"print(1)")], settings(tmp_path))
    with pytest.raises(CaptureRejected):
        load_capture_uploads([("sslkeylog.txt", b"CLIENT_RANDOM x y")], settings(tmp_path))


def test_rejects_nested_zip_and_traversal(tmp_path: Path) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("inner.zip", b"PK")
    with pytest.raises(CaptureRejected):
        load_capture_uploads([("bundle.zip", buffer.getvalue())], settings(tmp_path))
    with pytest.raises(Exception, match="an toàn"):
        load_capture_uploads([("../../etc/x.pcap", b"\xd4\xc3\xb2\xa1")], settings(tmp_path))


def test_demo_zip_bundle_is_accepted_with_keylog(tmp_path: Path) -> None:
    data = (CORPUS / "demo" / "vulnerable-system.zip").read_bytes()
    bundle = load_capture_uploads([("vulnerable-system.zip", data)], settings(tmp_path))
    assert len(bundle.files) > 20
    assert bundle.keylog is not None


def test_truncated_capture_is_reported_not_crashed(tmp_path: Path) -> None:
    data = (CORPUS / "lab/development/fixed-nonce/02-encrypt-decrypt.pcapng").read_bytes()
    result = CaptureScanService(settings(tmp_path), None).scan_uploads(
        [("cut.pcapng", data[: len(data) // 2 + 7])]
    )
    assert result.summary.status == "completed_with_warnings"
    assert result.stats.warnings


# ------------------------------------------------------------------ reassembly
def segment(frame: int, seq: int, payload: bytes, src: str = "10.0.0.1") -> TcpSegment:
    dst = "10.0.0.2" if src == "10.0.0.1" else "10.0.0.1"
    sport, dport = (5000, 80) if src == "10.0.0.1" else (80, 5000)
    return TcpSegment("f.pcap", frame, float(frame), src, sport, dst, dport, seq, 0x18, payload)


def test_reassembly_orders_and_drops_retransmissions() -> None:
    syn = TcpSegment("f.pcap", 1, 1.0, "10.0.0.1", 5000, "10.0.0.2", 80, 99, 0x02, b"")
    segments = [syn, segment(2, 106, b"WORLD"), segment(3, 100, b"HELLO "),
                segment(4, 100, b"HELLO "), segment(5, 108, b"RLD!!")]
    conn = reassemble(segments, 1024)[0]
    assert bytes(conn.to_server.data) == b"HELLO WORLD!!"
    assert conn.client == ("10.0.0.1", 5000)


# ------------------------------------------------------------------ lab detection
@pytest.mark.parametrize(
    ("scenario", "expected"),
    [
        ("fixed-nonce", {"KN003"}),
        ("counter-reset-on-restart", {"KN004"}),
        ("time-derived-nonce", {"KN002"}),
        ("short-gcm-nonce", {"KN008"}),
        ("static-server-ecdh", {"KN012"}),
        ("weak-ffdh-1024", {"KN012"}),
        ("kms-raw-key-cleartext", {"KN009"}),
        ("aes-ecb", {"KN013"}),
        ("cbc-padding-oracle", {"KN014"}),
        ("expired-key-still-used", {"KN006"}),
        ("weak-cert-rsa1024-expired", {"KN015"}),
        ("tls12-static-rsa", {"KN010"}),
        ("tls12-dhe-1024", {"KN012"}),
        ("tls-downgrade-rc4", {"KN010", "KN011"}),
        ("ssh-weak-legacy", {"KN016"}),
        ("tls12-gcm-explicit-nonce-reuse", {"KN004"}),
        ("jwt-alg-none-cleartext", {"KN017", "KN018"}),
        ("ftp-cleartext-login", {"KN018"}),
        ("hardened-tls13", set()),
        ("safe-counter-nonce-persistent", set()),
        ("safe-kms-wrapped-key-cleartext", set()),
        ("ssh-modern-strict", set()),
        ("tls12-gcm-counter-nonce", set()),
        ("smtp-starttls-auth", set()),
    ],
)
def test_lab_scenarios_detect_injected_flaw_only(
    tmp_path: Path, scenario: str, expected: set[str]
) -> None:
    result = CaptureScanService(settings(tmp_path), None).scan_uploads(lab_items(scenario))
    assert rules(result) == expected


def test_counter_reset_is_confirmed_across_capture_files(tmp_path: Path) -> None:
    result = CaptureScanService(settings(tmp_path), None).scan_uploads(
        lab_items("counter-reset-on-restart")
    )
    finding = next(f for f in result.findings if f.rule_id == "KN004")
    assert finding.status == "dynamic_confirmed"
    assert finding.evidence["cross_file"] is True
    assert finding.evidence["evidence_scope"] == "observed_in_supplied_capture_only"


def test_without_keylog_tls_payload_is_reported_not_decrypted(tmp_path: Path) -> None:
    result = CaptureScanService(settings(tmp_path), None).scan_uploads(
        lab_items("fixed-nonce", keylog=False)
    )
    assert "KN003" not in rules(result)
    assert result.stats.tls_not_decrypted == result.stats.tls_sessions > 0
    assert result.stats.keylog_provided is False


def _plain_capture(bodies: list[dict]) -> bytes:
    capture = Capture(datetime(2026, 12, 1, 9, 0, tzinfo=UTC))
    channel = PlainChannel(TcpConnection(capture, "10.9.0.1", 40001, "10.9.0.2", 8080, 7))
    for body in bodies:
        payload = json.dumps(body).encode()
        request = (b"POST /api/v1/messages HTTP/1.1\r\nContent-Length: "
                   + str(len(payload)).encode() + b"\r\n\r\n" + payload)
        channel.exchange(request, lambda _: b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\n{}")
    channel.close()
    return capture.write()


def test_resent_identical_message_is_not_nonce_reuse(tmp_path: Path) -> None:
    message = {"key_id": "k1", "alg": "AES-256-GCM", "nonce": base64.b64encode(b"n" * 12).decode(),
               "ciphertext": base64.b64encode(b"c" * 40).decode()}
    result = CaptureScanService(settings(tmp_path), None).scan_uploads(
        [("echo.pcapng", _plain_capture([message, message]))]
    )
    assert rules(result) == set()


def test_secret_canaries_never_reach_storage_response_or_ai_payload(tmp_path: Path) -> None:
    canary_key = b"CANARY-KEY-0123456789abcdef!!"
    canary_nonce = b"CANARYNONCE!"
    bodies = [
        {"key_id": "vault-1", "key": base64.b64encode(canary_key).decode()},
        {"key_id": "k2", "alg": "AES-256-GCM", "nonce": base64.b64encode(canary_nonce).decode(),
         "ciphertext": base64.b64encode(b"A" * 32).decode()},
        {"key_id": "k2", "alg": "AES-256-GCM", "nonce": base64.b64encode(canary_nonce).decode(),
         "ciphertext": base64.b64encode(b"B" * 32).decode()},
    ]
    keylog_secret = (CORPUS / "lab/development/hardened-tls13/sslkeylog.txt").read_text()
    secret_hex = keylog_secret.split()[2]
    cfg = settings(tmp_path)
    store = EvidenceStore(cfg.db_path)
    items = [("canary.pcapng", _plain_capture(bodies))] + lab_items("hardened-tls13")
    result = CaptureScanService(cfg, store).scan_uploads(items)
    assert {"KN009", "KN003"} <= rules(result)

    forbidden = [canary_key, canary_nonce, base64.b64encode(canary_key),
                 base64.b64encode(canary_nonce), canary_key.hex().encode(), secret_hex.encode()]
    database = cfg.db_path.read_bytes()
    response = json.dumps([f.model_dump(mode="json") for f in result.findings]).encode()
    payloads = b"".join(
        json.dumps(AIAdapter._safe_payload(f, store.evidence_for_finding(f.finding_id)),
                   default=str).encode()
        for f in result.findings
    )
    for blob in (database, response, payloads):
        for value in forbidden:
            assert value not in blob
    assert store.verify_evidence_integrity()["valid"] is True


def _raw_capture(server_port: int, client_bytes: bytes, server_bytes: bytes = b"") -> bytes:
    capture = Capture(datetime(2026, 12, 1, 9, 0, tzinfo=UTC))
    conn = TcpConnection(capture, "10.9.0.1", 40101, "10.9.0.2", server_port, 11)
    if server_bytes:
        conn.send("s", server_bytes)
    conn.send("c", client_bytes)
    conn.close()
    return capture.write()


def test_cleartext_credentials_and_unsigned_jwt_are_detected_without_leaking(
    tmp_path: Path,
) -> None:
    canary_password = b"CanaryPassw0rd-XYZ"
    header = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=")
    claims = base64.urlsafe_b64encode(b'{"sub":"canary-user"}').rstrip(b"=")
    canary_jwt = header + b"." + claims + b"."
    form = b"username=alice&password=" + canary_password
    http = (b"POST /login?apiKey=CanaryApiKey1234 HTTP/1.1\r\nHost: x\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\nAuthorization: Bearer "
            + canary_jwt + b"\r\nContent-Length: " + str(len(form)).encode()
            + b"\r\n\r\n" + form)
    items = [
        ("ftp.pcapng", _raw_capture(21, b"USER ops\r\nPASS " + canary_password + b"\r\n",
                                    b"220 ready\r\n")),
        ("http.pcapng", _raw_capture(8080, http)),
    ]
    cfg = settings(tmp_path)
    store = EvidenceStore(cfg.db_path)
    result = CaptureScanService(cfg, store).scan_uploads(items)
    assert rules(result) == {"KN017", "KN018", "KN037"}  # the API key is also in the query
    reasons = {r for f in result.findings for r in f.evidence["reason_codes"]}
    assert {"FTP_OR_POP3_PASS_COMMAND", "CREDENTIAL_FIELD_IN_CLEARTEXT_MESSAGE",
            "JWT_ALG_NONE_UNSIGNED", "JWT_BEARER_TOKEN_IN_CLEARTEXT"} <= reasons
    fields = {o.get("field") for f in result.findings for o in f.evidence["occurrences"]}
    assert {"password", "apikey"} <= fields
    database = cfg.db_path.read_bytes()
    response = json.dumps([f.model_dump(mode="json") for f in result.findings]).encode()
    for blob in (database, response):
        for value in (canary_password, canary_jwt, b"CanaryApiKey1234", claims):
            assert value not in blob


def test_camel_case_field_names_are_normalized(tmp_path: Path) -> None:
    nonce = "00112233445566778899aabb"
    bodies = [{"keyId": "k9", "Algorithm": "AES-256-GCM", "nonceHex": nonce,
               "cipherText": base64.b64encode(bytes([i]) * 32).decode()} for i in range(3)]
    result = CaptureScanService(settings(tmp_path), None).scan_uploads(
        [("camel.pcapng", _plain_capture(bodies))]
    )
    assert "KN003" in rules(result)


def test_ssh_chacha_without_strict_kex_is_flagged_for_review(tmp_path: Path) -> None:
    from lab.securevault import protocols

    server = {"kex": ["curve25519-sha256"], "hostkey": ["ssh-ed25519"],
              "enc": ["chacha20-poly1305@openssh.com"], "mac": ["hmac-sha2-256-etm@openssh.com"]}
    client = dict(protocols.MODERN_CLIENT, kex=["curve25519-sha256"])
    protocols._ssh_session(tmp_path, datetime(2026, 12, 1, tzinfo=UTC), 0,
                           b"SSH-2.0-OpenSSH_9.3", client, server)
    data = next(tmp_path.glob("*.pcapng")).read_bytes()
    result = CaptureScanService(settings(tmp_path), None).scan_uploads([("ssh.pcapng", data)])
    finding = next(f for f in result.findings if f.rule_id == "KN016")
    assert finding.status == "needs_review"
    assert finding.evidence["reason_codes"] == ["SSH_PREFIX_TRUNCATION_EXPOSURE_NO_STRICT_KEX"]
    assert finding.evidence["occurrences"][0]["candidate_cve"] == "CVE-2023-48795"


def test_tls12_gcm_explicit_nonce_reuse_needs_no_keylog(tmp_path: Path) -> None:
    result = CaptureScanService(settings(tmp_path), None).scan_uploads(
        lab_items("tls12-gcm-explicit-nonce-reuse"))
    finding = next(f for f in result.findings if f.rule_id == "KN004")
    assert finding.status == "dynamic_confirmed"
    assert finding.evidence["reason_codes"] == ["TLS_GCM_EXPLICIT_NONCE_REPEATED"]
    assert result.stats.keylog_provided is False


# ------------------------------------------------------------------ public datasets
@pytest.mark.parametrize(
    ("capture", "reason"),
    [
        ("ssh_coverage.pcap", "SSH_NEGOTIATED_CIPHER_3DES"),
        ("pgsql_coverage.pcapng", "POSTGRES_CLEARTEXT_PASSWORD_AUTH"),
        ("ldap_coverage.pcap", "LDAP_SIMPLE_BIND_CLEARTEXT"),
        ("mqtt_coverage.pcap", "MQTT_CONNECT_PASSWORD_CLEARTEXT"),
        ("snakeoil-dtls.pcap", "DTLS_VERSION_BELOW_1_2"),
    ],
)
def test_foreign_public_captures_are_analyzed(tmp_path: Path, capture: str, reason: str) -> None:
    data = (CORPUS / "public/wireshark-unseen" / capture).read_bytes()
    result = CaptureScanService(settings(tmp_path), None).scan_uploads([(capture, data)])
    assert reason in {r for f in result.findings for r in f.evidence["reason_codes"]}


def test_protocol_inventory_reports_what_was_not_analyzed(tmp_path: Path) -> None:
    folder = CORPUS / "public/wireshark-unseen"
    items = [(n, (folder / n).read_bytes())
             for n in ("kerberos-login-alias.pcap", "snakeoil-dtls.pcap", "ssh_robustness.pcapng")]
    stats = CaptureScanService(settings(tmp_path), None).scan_uploads(items).stats
    assert stats.protocols["udp/kerberos"] == 1
    assert stats.analysis_coverage["udp/kerberos"] == "encryption type of tickets and replies"
    assert stats.analysis_coverage["udp/dtls"].startswith("handshake")
    assert stats.dtls_sessions == 1 and stats.ssh_sessions >= 1



def test_public_wireshark_capture_flags_rc4_and_small_rsa(tmp_path: Path) -> None:
    data = (CORPUS / "public/wireshark/tls_coverage.pcapng").read_bytes()
    result = CaptureScanService(settings(tmp_path), None).scan_uploads(
        [("tls_coverage.pcapng", data)]
    )
    reasons = {r for f in result.findings for r in f.evidence["reason_codes"]}
    assert {"WEAK_CIPHER_RC4", "TLS_VERSION_BELOW_1_2", "CERT_RSA_KEY_BELOW_2048"} <= reasons


def test_public_tls13_capture_decrypts_with_published_keylog(tmp_path: Path) -> None:
    folder = CORPUS / "public/wireshark"
    result = CaptureScanService(settings(tmp_path), None).scan_uploads(
        [("tls13-rfc8446.pcap", (folder / "tls13-rfc8446.pcap").read_bytes()),
         ("tls13.keylog", (folder / "tls13-rfc8446.keys").read_bytes())]
    )
    assert result.stats.tls_decrypted >= 1
    assert rules(result) == set()


def test_capture_corpus_evaluation_matches_manifest_and_digests() -> None:
    report = evaluate_captures(CORPUS)
    failures = [c["case_id"] for c in report["cases"] if not c["passed"]]
    assert failures == []
    assert report["metrics_by_split"]["heldout"]["fn"] == 0
    assert "do not imply production accuracy" in report["ground_truth_note"]


def test_scanner_package_never_imports_lab_code() -> None:
    for path in (ROOT / "src" / "keynonce_guard").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "securevault" not in text and "from lab" not in text


# ------------------------------------------------------------------ API
def test_capture_api_accepts_many_files(tmp_path: Path) -> None:
    client = TestClient(create_app(settings(tmp_path)))
    files = [("files", (name, data, "application/octet-stream"))
             for name, data in lab_items("kms-raw-key-cleartext")]
    response = client.post("/api/v1/captures/scans", files=files)
    assert response.status_code == 201
    body = response.json()
    assert body["stats"]["files"] == 4
    assert [f["rule_id"] for f in body["findings"]] == ["KN009"]
    finding_id = body["findings"][0]["finding_id"]
    detail = client.get(f"/api/v1/findings/{finding_id}").json()
    assert detail["evidence"][0]["tool_id"] == "capture-protocol-analyzer"
    explain = client.post(f"/api/v1/findings/{finding_id}/explain").json()
    assert explain["provider"] == "deterministic-fallback"

    bad = client.post("/api/v1/captures/scans",
                      files=[("files", ("x.pcap", b"not a capture", "application/octet-stream"))])
    assert bad.status_code == 400


def test_mutated_captures_never_raise_unexpected_errors(tmp_path: Path) -> None:
    import random

    service = CaptureScanService(settings(tmp_path), None)
    sources = [
        (CORPUS / "lab/development/hardened-tls13/02-encrypt-decrypt.pcapng").read_bytes(),
        (CORPUS / "public/wireshark/tls_coverage.pcapng").read_bytes(),
        (CORPUS / "public/wireshark-unseen/ssh_robustness.pcapng").read_bytes(),
        (CORPUS / "public/wireshark-unseen/pgsql_coverage.pcapng").read_bytes(),
        (CORPUS / "lab/development/jwt-alg-none-cleartext/01-api-call.pcapng").read_bytes(),
    ]
    keylog = (CORPUS / "lab/development/hardened-tls13/sslkeylog.txt").read_bytes()
    rng = random.Random(1337)
    for _ in range(400):
        data = bytearray(rng.choice(sources))
        for _ in range(rng.randint(1, 40)):
            position = rng.randrange(24, len(data))
            data[position] = rng.randrange(256)
        try:
            service.scan_uploads([("m.pcapng", bytes(data)), ("k.keylog", keylog)])
        except CaptureRejected:
            pass


def _cert_with_usage(usage):
    from datetime import timedelta

    from cryptography import x509 as cx
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = cx.Name([cx.NameAttribute(NameOID.COMMON_NAME, "svc.example")])
    now = datetime.now(UTC)
    build = (cx.CertificateBuilder().subject_name(name).issuer_name(name)
             .public_key(key.public_key()).serial_number(1)
             .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30))
             .add_extension(cx.SubjectAlternativeName([cx.DNSName("svc.example")]), False)
             .add_extension(cx.ExtendedKeyUsage(usage), False))
    return build.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def test_server_presenting_a_client_certificate() -> None:
    from types import SimpleNamespace

    from cryptography.x509.oid import ExtendedKeyUsageOID as Eku

    from keynonce_guard.capture.detectors import _certificate_checks

    def reasons(usage):
        found = []
        session = SimpleNamespace(
            certificates=[_cert_with_usage(usage)], certificate_frame=3, server_hello_frame=2,
            connection=SimpleNamespace(start_ts=datetime.now(UTC).timestamp()),
            client_hello=SimpleNamespace(sni="svc.example"), server_hello=None, unfinished=False)
        _certificate_checks(session, "10.0.0.2:443", lambda rule, key, reason, *a, **k:
                            found.append(reason))
        return found

    assert reasons([Eku.CLIENT_AUTH]) == ["SERVER_CERT_WITHOUT_SERVER_AUTH"]
    assert reasons([Eku.SERVER_AUTH, Eku.CLIENT_AUTH]) == []


def test_post_quantum_certificate_over_a_classical_key_exchange() -> None:
    from datetime import timedelta
    from types import SimpleNamespace

    from cryptography import x509 as cx
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa

    from keynonce_guard.capture.detectors import _certificate_checks

    now = datetime.now(UTC)
    name = cx.Name([cx.NameAttribute(cx.NameOID.COMMON_NAME, "svc.example")])

    def reasons(key, digest, group):
        cert = (cx.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(1)
                .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=9))
                .add_extension(cx.SubjectAlternativeName([cx.DNSName("svc.example")]), False)
                .sign(key, digest))
        found = []
        session = SimpleNamespace(
            certificates=[cert.public_bytes(serialization.Encoding.DER)], certificate_frame=3,
            server_hello_frame=2, connection=SimpleNamespace(start_ts=now.timestamp()),
            client_hello=SimpleNamespace(sni="svc.example"), unfinished=False,
            server_hello=SimpleNamespace(key_share_group=group))
        _certificate_checks(session, "10.0.0.2:443", lambda rule, key, reason, *a, **k:
                            found.append((rule, reason)))
        return found

    new, old = mldsa.MLDSA65PrivateKey.generate(), ec.generate_private_key(ec.SECP256R1())
    assert reasons(new, None, 0x001D) == [("KN010", "PQ_CERTIFICATE_WITH_CLASSICAL_KEY_EXCHANGE")]
    assert reasons(new, None, 0x11EC) == []  # X25519MLKEM768
    # an all-classical handshake is the ordinary state of the Internet: counted, not reported
    assert reasons(old, hashes.SHA256(), 0x001D) == []


def test_key_exchange_groups_are_recorded(tmp_path: Path) -> None:
    result = CaptureScanService(settings(tmp_path), None).scan_uploads(lab_items("aes-ecb"))
    assert result.stats.key_exchange_groups == {"X25519MLKEM768 (hậu lượng tử)": 4}


def test_point_not_on_its_named_curve() -> None:
    from types import SimpleNamespace

    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from keynonce_guard.capture.detectors import _off_curve, _point_checks

    good = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    bad = bytearray(good)
    bad[-1] ^= 1
    assert not _off_curve(0x0017, good)
    assert _off_curve(0x0017, bytes(bad))
    assert not _off_curve(0x001D, bytes(bad))  # x25519 takes any string by design
    assert not _off_curve(0x0017, good[:-1])  # wrong length: the parser may be at fault

    def reasons(point: bytes, unfinished: bool) -> list[str]:
        found: list[str] = []
        session = SimpleNamespace(
            client_hello=SimpleNamespace(key_shares=[(0x0017, point)]), client_hello_frame=1,
            server_hello=SimpleNamespace(key_share_group=0x0017, key_share_public=good),
            server_hello_frame=2, server_key_exchange=None, client_public=None,
            client_public_frame=None, ske_frame=None, unfinished=unfinished)
        _point_checks(session, lambda rule, key, reason, *a, **k: found.append(reason))
        return found

    assert reasons(bytes(bad), False) == ["EC_POINT_NOT_ON_CURVE_ACCEPTED"]
    assert reasons(bytes(bad), True) == ["EC_POINT_NOT_ON_CURVE_REJECTED"]
    assert reasons(good, False) == []
