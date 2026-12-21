"""Mixed bundle: PCAPs, audit logs and an SBOM routed to their analysers and joined by run id."""

from __future__ import annotations

import io
import json
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from keynonce_guard.app import create_app
from keynonce_guard.bundle import BundleRejected, BundleService, merge_runs, route
from keynonce_guard.config import Settings
from keynonce_guard.deps.service import DependencyScanService
from keynonce_guard.deps.vulndb import VulnStore
from keynonce_guard.ingest import UploadRejected
from keynonce_guard.storage import EvidenceStore

ROOT = Path(__file__).parents[1]
PCAP = ROOT / "corpus" / "pcap" / "lab" / "development"
LOGS = ROOT / "examples" / "hunt"
SNAPSHOT = ROOT / "corpus" / "deps" / "vulndb"


def _no_network(url: str, body: bytes | None) -> bytes:
    raise AssertionError(f"unexpected network call to {url}")


def _zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buf.getvalue()


def _service(tmp_path: Path) -> tuple[BundleService, Settings]:
    settings = replace(Settings.from_env(), db_path=tmp_path / "db.sqlite", ai_enabled=False,
                       offline=True)
    store = EvidenceStore(settings.db_path)
    vulns = VulnStore(tmp_path / "cache", fetch=_no_network, offline=True, seeds=(SNAPSHOT,))
    return BundleService(settings, store, deps=DependencyScanService(settings, store,
                                                                     vulns=vulns)), settings


def _mixed() -> bytes:
    rsa = PCAP / "tls12-static-rsa" / "01-key-exchange.pcapng"
    tls13 = PCAP / "hardened-tls13" / "01-key-exchange.pcapng"
    return _zip({
        "case/run1/client.pcapng": rsa.read_bytes(),
        "case/run1/audit.log": (LOGS / "audit.log").read_bytes(),
        "case/run2/client.pcapng": tls13.read_bytes(),
        "case/run2/cloudtrail.json": (LOGS / "cloudtrail-burst.json").read_bytes(),
        "case/run3/sysmon.xml": (LOGS / "sysmon.xml").read_bytes(),
        "case/requirements.txt": b"rsa==4.0\n",
    })


def test_routing_by_name_and_content() -> None:
    assert route("a/x.pcapng", b"") == "capture"
    assert route("a/sslkeylog.txt", b"") == "capture"
    assert route("runs.json", b"{}") == "manifest"
    assert route("requirements-prod.txt", b"") == "inventory"
    assert route("bom.json", json.dumps({"bomFormat": "CycloneDX"}).encode()) == "inventory"
    assert route("trail.json", json.dumps({"Records": []}).encode()) == "log"
    assert route("audit.log", b"type=SYSCALL") == "log"
    assert route("etc/sshd_config", b"Ciphers aes128-cbc\nProtocol 2\n") == "config"
    assert route("nginx.conf", b"server {\n  ssl_protocols TLSv1 TLSv1.2;\n}\n") == "config"


def test_mixed_bundle_joins_parts_by_run_id(tmp_path: Path) -> None:
    service, _ = _service(tmp_path)
    result = service.scan_uploads([("evidence.zip", _mixed())])
    parts = result.parts
    assert set(parts) == {"capture", "log", "inventory"}
    assert parts["capture"]["scan_id"].startswith("CS-")
    assert parts["log"]["scan_id"].startswith("HT-")
    assert parts["inventory"]["scan_id"].startswith("SB-")
    runs = result.runs
    assert runs["run_count"] == 3 and runs["methods"] == ["directory"]
    assert set(runs["runs"]["run1"]) == {"capture", "log"}
    assert runs["runs"]["run1"]["capture"]["packets"] > 0
    assert runs["runs"]["run1"]["log"]["events"] > 0
    # run3 has logs only: flagged, never filled in
    assert runs["runs"]["run3"].keys() == {"log"}
    assert runs["runs_missing_a_source"] == ["run3"]
    # lab PCAPs and the example logs were recorded on different days: flagged, not trusted
    assert runs["runs"]["run1"]["capture"]["time_range"] and runs["runs"]["run1"]["log"]["time_range"]
    assert set(runs["runs_time_mismatch"]) == {"run1", "run2"}
    assert runs["time_gap_seconds"]["run1"] > 600
    # SBOM is context, never a run
    assert "requirements.txt" not in json.dumps(runs)
    assert parts["inventory"]["finding_count"] >= 1  # rsa 4.0 has applicable advisories
    gate = result.gate
    assert gate["decision"] in ("CONDITIONAL", "FAIL")
    assert any("run3" in reason for reason in gate["reasons"])


def test_single_run_folder_per_part_keeps_run_ids(tmp_path: Path) -> None:
    """Logs only in run2/ must still be run2, not treated as the root folder."""
    service, _ = _service(tmp_path)
    rsa = (PCAP / "tls12-static-rsa" / "01-key-exchange.pcapng").read_bytes()
    result = service.scan_uploads([("b.zip", _zip({
        "run1/a.pcapng": rsa, "run2/b.pcapng": rsa + b"",  # same bytes: capture dedupes
        "run2/audit.log": (LOGS / "audit.log").read_bytes()}))])
    assert result.runs["runs"]["run2"]["log"]["files"] == ["run2/audit.log"]


def test_failed_part_is_reported_and_others_still_run(tmp_path: Path) -> None:
    service, _ = _service(tmp_path)
    rsa = (PCAP / "tls12-static-rsa" / "01-key-exchange.pcapng").read_bytes()
    result = service.scan_uploads([("run1/a.pcapng", rsa), ("run1/notes.txt", b"hello")])
    assert "error" in result.parts["log"] and result.parts["capture"]["scan_id"]
    assert any("Log/telemetry" in reason for reason in result.gate["reasons"])
    with pytest.raises(BundleRejected):
        service.scan_uploads([])
    with pytest.raises(UploadRejected):  # path traversal inside the zip
        service.scan_uploads([("x.zip", _zip({"../evil.pcapng": rsa}))])


def test_overlapping_times_are_not_flagged() -> None:
    capture = {"runs": {"run1": {"files": ["a.pcapng"], "packets": 5, "finding_ids": [],
                                 "time_range": [1000.0, 1100.0]}}, "unassigned_files": []}
    log = {"runs": {"run1": {"files": ["a.log"], "events": 3, "finding_ids": [],
                             "time_range": [1090.0, 1500.0]}}, "unassigned_files": []}
    merged = merge_runs(capture, log)
    assert merged["runs_time_mismatch"] == [] and merged["time_gap_seconds"] == {"run1": 0.0}
    log["runs"]["run1"]["time_range"] = [1800.0, 1900.0]  # 700 s after the capture ends
    assert merge_runs(capture, log)["runs_time_mismatch"] == ["run1"]


def test_merge_runs_without_any_run_is_unknown() -> None:
    merged = merge_runs({"runs": {}, "unassigned_files": ["a.pcapng"]}, None)
    assert merged["run_count_status"] == "unknown" and merged["run_count"] == 0


def test_api_bundle_endpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(ROOT)
    settings = replace(Settings.from_env(), db_path=tmp_path / "db.sqlite", ai_enabled=False,
                       offline=True)
    client = TestClient(create_app(settings))
    response = client.post("/api/v1/bundles", files=[("files", ("evidence.zip", _mixed()))])
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["bundle_id"].startswith("BD-") and body["runs"]["run_count"] == 3
    for part in body["parts"].values():
        report = client.get(f"/api/v1/scans/{part['scan_id']}/report")
        assert report.status_code == 200
    assert client.post("/api/v1/bundles", files=[("files", ("x.zip", b"nope"))]).status_code == 400
    listed = client.get("/api/v1/bundles").json()
    assert listed[0]["bundle_id"] == body["bundle_id"] and listed[0]["run_count"] == 3
    again = client.get(f"/api/v1/bundles/{body['bundle_id']}").json()
    assert again["runs"] == body["runs"] and again["gate"] == body["gate"]
    assert client.get("/api/v1/bundles/BD-missing").status_code == 404


def test_config_files_join_the_bundle_as_context(tmp_path: Path) -> None:
    """Config files are scanned like config-scan, never counted as a run."""
    service, _ = _service(tmp_path)
    weak = ROOT / "examples" / "configs" / "weak"
    rsa = (PCAP / "tls12-static-rsa" / "01-key-exchange.pcapng").read_bytes()
    items = [("run1/a.pcapng", rsa)] + [(f"config/{p.name}", p.read_bytes())
                                        for p in sorted(weak.iterdir())]
    result = service.scan_uploads([("b.zip", _zip(dict(items)))])
    assert result.parts["config"]["scan_id"].startswith("CF-")
    assert result.parts["config"]["finding_count"] > 0
    assert result.runs["run_count"] == 1 and "config/sshd_config" not in json.dumps(result.runs)
    assert any(r.startswith("Cấu hình:") for r in result.gate["reasons"])
