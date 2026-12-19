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
        ("hardened-tls13", set()),
        ("safe-counter-nonce-persistent", set()),
        ("safe-kms-wrapped-key-cleartext", set()),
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


# ------------------------------------------------------------------ public datasets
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
