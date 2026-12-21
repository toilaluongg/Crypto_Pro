from __future__ import annotations

import base64
import json
import sqlite3
import sys
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

from fastapi.testclient import TestClient

from keynonce_guard.app import create_app
from keynonce_guard.capture.service import CaptureScanService
from keynonce_guard.config import Settings
from keynonce_guard.report import build_report, release_gate, render_html, to_sarif
from keynonce_guard.service import ScanService
from keynonce_guard.storage import EvidenceStore

ROOT = Path(__file__).parents[1]
CORPUS = ROOT / "corpus" / "pcap"
sys.path.insert(0, str(ROOT))

from lab.securevault.net import Capture, PlainChannel, TcpConnection


def settings(tmp_path: Path) -> Settings:
    return replace(Settings.from_env(), db_path=tmp_path / "db.sqlite", ai_enabled=False)


def lab_items(name: str) -> list:
    folder = CORPUS / "lab" / "development" / name
    items = [(p.name, p.read_bytes()) for p in sorted(folder.glob("*.pcapng"))]
    if (folder / "sslkeylog.txt").exists():
        items.append(("sslkeylog.txt", (folder / "sslkeylog.txt").read_bytes()))
    return items


CANARY_KEY = b"REPORT-CANARY-KEY-0123456789!!"


def _canary_capture() -> bytes:
    capture = Capture(datetime(2026, 12, 1, 9, 0, tzinfo=UTC))
    channel = PlainChannel(TcpConnection(capture, "10.9.0.1", 40001, "10.9.0.2", 8080, 7))
    payload = json.dumps({"key_id": "vault-1",
                          "key": base64.b64encode(CANARY_KEY).decode()}).encode()
    channel.exchange(b"POST /kms HTTP/1.1\r\nContent-Length: " + str(len(payload)).encode()
                     + b"\r\n\r\n" + payload,
                     lambda _: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
    channel.close()
    return capture.write()


def test_report_contains_no_secret_canary_or_ai_text(tmp_path: Path) -> None:
    cfg = settings(tmp_path)
    client = TestClient(create_app(cfg))
    keylog = (CORPUS / "lab/development/hardened-tls13/sslkeylog.txt").read_text()
    files = [("files", ("canary.pcapng", _canary_capture(), "application/octet-stream"))]
    files += [("files", (n, d, "application/octet-stream")) for n, d in lab_items("hardened-tls13")]
    scan = client.post("/api/v1/captures/scans", files=files).json()
    finding_id = scan["findings"][0]["finding_id"]
    explanation = client.post(f"/api/v1/findings/{finding_id}/explain").json()
    for fmt in ("json", "html", "sarif"):
        response = client.get(f"/api/v1/scans/{scan['summary']['scan_id']}/report?format={fmt}")
        assert response.status_code == 200
        body = response.content
        for secret in (CANARY_KEY, base64.b64encode(CANARY_KEY), keylog.split()[2].encode()):
            assert secret not in body
        assert explanation["explanation"]["summary"].encode() not in body


def test_report_is_reproducible_and_traceable(tmp_path: Path) -> None:
    cfg = settings(tmp_path)
    store = EvidenceStore(cfg.db_path)
    result = CaptureScanService(cfg, store).scan_uploads(lab_items("ssh-weak-legacy"))
    first = build_report(store, result.summary.scan_id, cfg)
    second = build_report(store, result.summary.scan_id, cfg)
    assert first["report_id"] != second["report_id"]
    assert first["content_digest"] == second["content_digest"]
    assert first["integrity"]["verdict"] == "verified"
    finding = first["findings"][0]
    assert finding["rule_id"] == "KN016" and finding["evidence_ids"]
    assert finding["traceability"]["requirement"] == "SR-05"
    cves = {c["id"] for f in first["findings"] for c in f["enrichment"]["candidate_cves"]}
    assert {"CVE-2008-5161", "CVE-2015-4000", "CVE-2016-2183"} <= cves
    assert first["scan"]["kind"] == "capture" and first["scan"]["bundle_digest"]
    assert first["config_fingerprint"].startswith("sha256:")
    corpus = first["validation_corpus"]
    assert corpus["corpus_digest"].startswith("sha256:") and {"pcap", "source"} <= set(corpus["corpus"])
    assert corpus["corpus_digest"] in render_html(first)
    assert first["release_gate"]["requires_human_signoff"] is True
    sarif = to_sarif(first)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "KN016"


def test_tampered_evidence_turns_report_not_verified_and_fails_gate(tmp_path: Path) -> None:
    cfg = settings(tmp_path)
    store = EvidenceStore(cfg.db_path)
    source = (b"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
              b"AESGCM(b'0123456789abcdef').encrypt(b'000000000000', b'x', None)\n")
    scan = ScanService(cfg, store).scan_upload("weak.py", source)
    with sqlite3.connect(cfg.db_path) as conn:
        conn.execute("UPDATE evidence SET payload_json = replace(payload_json, 'KN', 'XX')")
    report = build_report(store, scan.summary.scan_id, cfg)
    assert report["integrity"]["verdict"] == "not_verified"
    assert {f["reported_status"] for f in report["findings"]} == {"not_verified"}
    assert report["release_gate"]["decision"] == "FAIL"


def test_release_gate_rules() -> None:
    high = {"status": "dynamic_confirmed", "severity": "high"}
    medium = {"status": "dynamic_confirmed", "severity": "medium"}
    assert release_gate([high], True, [])["decision"] == "FAIL"
    assert release_gate([medium], True, [])["decision"] == "CONDITIONAL"
    assert release_gate([], True, ["1 phiên TLS không giải mã"])["decision"] == "CONDITIONAL"
    assert release_gate([], True, [])["decision"] == "PASS"
    assert release_gate([], False, [])["decision"] == "FAIL"


def test_capture_report_lists_coverage_and_undecrypted_sessions(tmp_path: Path) -> None:
    cfg = settings(tmp_path)
    store = EvidenceStore(cfg.db_path)
    folder = CORPUS / "public/wireshark-unseen"
    items = [(n, (folder / n).read_bytes()) for n in ("sip.pcapng", "tds_tls.pcapng")]
    result = CaptureScanService(cfg, store).scan_uploads(items)
    report = build_report(store, result.summary.scan_id, cfg)
    joined = " ".join(report["limitations"])
    assert "không giải mã được" in joined and "udp/sip" in joined
    assert report["release_gate"]["decision"] == "CONDITIONAL"
    html = render_html(report)
    assert "Độ phủ giao thức" in html and "<script" not in html


def test_report_api_rejects_unknown_scan_and_format(tmp_path: Path) -> None:
    client = TestClient(create_app(settings(tmp_path)))
    assert client.get("/api/v1/scans/..%2F..%2Fetc/report").status_code == 404
    assert client.get("/api/v1/scans/S-missing/report").status_code == 404
    demo = client.post("/api/v1/demo/hardened-system").json()
    scan_id = demo["summary"]["scan_id"]
    assert client.get(f"/api/v1/scans/{scan_id}/report?format=pdf").status_code == 400
    assert client.post("/api/v1/demo/..%2Fsecret").status_code == 404
    history = client.get("/api/v1/scans").json()
    assert history[0]["scan_id"] == scan_id
    home = client.get("/").text
    assert "Pentest PCAP" in home and "Lịch sử scan" in home
    evaluation = client.get("/api/v1/evaluation").json()
    assert "capture" in evaluation and "cases" not in evaluation["capture"]
