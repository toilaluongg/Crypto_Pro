"""Hunting on real audit-log formats (P0-REAL-03): adapters, baseline analytics, benign controls."""

from __future__ import annotations

import io
import json
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from keynonce_guard.app import create_app
from keynonce_guard.config import Settings
from keynonce_guard.hunt.adapters import AdapterError, is_private_key_path, parse_log
from keynonce_guard.hunt.evaluate import evaluate_hunt
from keynonce_guard.hunt.service import HuntRejected, HuntScanService
from keynonce_guard.ingest import UploadRejected
from keynonce_guard.report import build_report, render_html
from keynonce_guard.storage import EvidenceStore

ROOT = Path(__file__).parents[1]
CASES = ROOT / "corpus" / "hunt" / "cases"


def _case(case_id: str) -> tuple[list[tuple[str, bytes]], bytes | None]:
    folder = CASES / case_id
    logs = [(p.name, p.read_bytes()) for p in sorted(folder.iterdir()) if p.name != "baseline.yaml"]
    baseline = folder / "baseline.yaml"
    return logs, baseline.read_bytes() if baseline.exists() else None


def _rules(case_id: str) -> dict[str, dict]:
    logs, baseline = _case(case_id)
    result = HuntScanService(None).scan_uploads(logs, baseline)
    return {f.rule_id: f.evidence for f in result.findings}


@pytest.mark.parametrize(("case_id", "source", "operation"), [
    ("ct-new-principal", "cloudtrail", "secret.read"),
    ("az-key-purge", "azure-keyvault", "key.destroy"),
    ("gcp-burst", "gcp-audit", "secret.read"),
    ("auditd-key-read-unexpected", "auditd", "keyfile.read"),
    ("sysmon-key-file-dropped", "sysmon", "keyfile.write"),
    ("sysmon-winlogbeat-openssl-pkcs12", "sysmon", "keyfile.read"),
])
def test_adapters_normalise_vendor_formats(case_id: str, source: str, operation: str) -> None:
    logs, _ = _case(case_id)
    events, seen = parse_log(*logs[0])
    assert seen.get(source)
    assert {e.source for e in events} == {source}
    assert operation in {e.operation for e in events}
    assert all(e.timestamp.tzinfo is not None and e.event_id for e in events)


def test_cloudtrail_assumed_role_uses_stable_issuer_and_denied_results() -> None:
    events, _ = parse_log(*_case("ct-denied-then-success")[0][0])
    principals = {e.principal for e in events}
    assert "arn:aws:iam::111122223333:role/payments-api" in principals
    assert not any(":assumed-role/" in p for p in principals)
    assert {"denied", "success"} <= {e.result for e in events}


def test_cloudtrail_new_principal_and_region_outside_learned_baseline() -> None:
    found = _rules("ct-new-principal")
    assert set(found) == {"KN021"}
    assert found["KN021"]["subject"].endswith(":user/mallory")
    assert found["KN021"]["baseline_source"] == "learned"
    assert found["KN021"]["occurrence_count"] == 1  # routine traffic is not judged
    assert set(_rules("ct-unusual-region")["KN021"]["reason_codes"]) == {"REGION_NOT_IN_BASELINE"}
    assert _rules("ct-new-principal-benign") == {}


def test_burst_by_human_fires_but_automation_role_is_benign() -> None:
    burst = _rules("ct-burst")["KN022"]
    assert burst["distinct_resources"] == 25 and burst["threshold"] == 10
    assert all(fp.startswith("hmac-sha256:") for fp in burst["resource_fingerprints"])
    assert "secretsmanager" not in json.dumps(burst["resource_fingerprints"])
    assert _rules("ct-burst-benign-automation") == {}
    assert _rules("gcp-burst-benign-below-threshold") == {}


def test_denied_then_success_requires_threshold() -> None:
    assert _rules("ct-denied-then-success")["KN023"]["denied_count"] == 4
    assert _rules("gcp-denied-then-success")["KN023"]["denied_count"] == 3
    assert _rules("ct-denied-then-success-benign") == {}
    assert _rules("gcp-denied-benign-no-success") == {}


def test_key_destruction_by_non_automation() -> None:
    assert "KN024" in _rules("ct-schedule-key-deletion")
    purge = _rules("az-key-purge")["KN024"]
    assert purge["subject"] == "eve@contoso.example"
    assert purge["operations"] == ["keyvault:KeyDelete", "keyvault:KeyPurge"]
    assert _rules("ct-disable-key-benign-rotation") == {}
    assert _rules("az-key-delete-benign-automation") == {}


def test_auditd_and_sysmon_private_key_access() -> None:
    assert _rules("auditd-key-read-unexpected")["KN025"]["processes"] == ["python3.12"]
    assert _rules("sysmon-certutil-export")["KN025"]["processes"] == ["certutil.exe"]
    assert "KN025" in _rules("sysmon-key-file-dropped")
    for benign in ("auditd-key-read-benign-nginx", "auditd-public-cert-benign",
                   "sysmon-benign-file-create", "sysmon-winlogbeat-benign"):
        assert _rules(benign) == {}, benign
    assert is_private_key_path("/etc/ssl/private/a.key")
    assert is_private_key_path("C:\\Users\\x\\.ssh\\id_ed25519")
    assert not is_private_key_path("/etc/ssl/certs/fullchain.pem")


def test_hunt_findings_are_hypotheses_and_report_is_conditional(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "db.sqlite")
    logs, baseline = _case("ct-burst")
    result = HuntScanService(store).scan_uploads(logs, baseline)
    assert {f.status for f in result.findings} == {"needs_review"}
    settings = replace(Settings.from_env(), db_path=tmp_path / "db.sqlite", ai_enabled=False)
    report = build_report(store, result.summary.scan_id, settings)
    assert report["scan"]["kind"] == "hunt"
    assert report["release_gate"]["decision"] == "CONDITIONAL"
    assert report["hunt"]["baseline"]["source"] == "file"
    assert "T1555.006" in {t["id"] for t in report["threat_hunting"]}
    assert "ops-oncall" in render_html(report)
    learned = HuntScanService(store).scan_uploads(_case("ct-new-principal")[0])
    report = build_report(store, learned.summary.scan_id, settings)
    assert any("Baseline học" in item for item in report["limitations"])


def test_hostile_inputs_are_rejected_safely() -> None:
    service = HuntScanService(None)
    xxe = (b'<?xml version="1.0"?><!DOCTYPE e [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
           b"<Events><Event>&x;</Event></Events>")
    with pytest.raises(AdapterError):
        parse_log("sysmon.xml", xxe)
    with pytest.raises(HuntRejected):
        service.scan_uploads([("sysmon.xml", xxe)])
    with pytest.raises(HuntRejected):
        service.scan_uploads([("notes.json", b'{"hello": "world"}')])
    with pytest.raises(HuntRejected):
        service.scan_uploads(_case("ct-burst")[0], b"burst_threshold: -1\n")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("../x/cloudtrail.json", "{}")
    with pytest.raises(UploadRejected):
        service.scan_uploads([("logs.zip", buf.getvalue())])


def test_api_hunt_scan_with_baseline(tmp_path: Path) -> None:
    settings = replace(Settings.from_env(), db_path=tmp_path / "db.sqlite", ai_enabled=False)
    client = TestClient(create_app(settings))
    logs, baseline = _case("ct-burst")
    files = [("files", (n, d)) for n, d in logs] + [("baseline", ("baseline.yaml", baseline))]
    response = client.post("/api/v1/hunt/scans", files=files)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["summary"]["scan_id"].startswith("HT-")
    assert [f["rule_id"] for f in body["findings"]] == ["KN022"]
    report = client.get(f"/api/v1/scans/{body['summary']['scan_id']}/report").json()
    assert report["findings"][0]["hunt"]["subject"].endswith("ops-oncall")
    bad = client.post("/api/v1/hunt/scans", files=[("files", ("x.json", b"[1,2]"))])
    assert bad.status_code == 400


def test_hunt_corpus_meets_e5_acceptance() -> None:
    result = evaluate_hunt(ROOT / "corpus" / "hunt")
    labels = {c["label"] for c in result["cases"]}
    assert labels == {"positive", "benign_control"}
    assert result["case_count"] >= 20
    assert result["overall"]["fp"] == 0 and result["overall"]["fn"] == 0
    assert set(result["per_source"]) == {"cloudtrail", "azure-keyvault", "gcp-audit", "auditd",
                                         "sysmon"}


# ------------------------------------------------------------------ runs (shared with captures)
EX = ROOT / "examples" / "hunt"


def test_log_runs_use_the_capture_run_vocabulary(tmp_path: Path) -> None:
    """run1/ and run2/ folders map to the same run ids a capture bundle would get."""
    store = EvidenceStore(tmp_path / "db.sqlite")
    items = [("run1/audit.log", (EX / "audit.log").read_bytes()),
             ("run1/sysmon.xml", (EX / "sysmon.xml").read_bytes()),
             ("run2/cloudtrail-burst.json", (EX / "cloudtrail-burst.json").read_bytes()),
             ("run2/audit-copy.log", (EX / "audit.log").read_bytes())]
    result = HuntScanService(store).scan_uploads(items, (EX / "baseline.yaml").read_bytes())
    runs = result.info["runs"]
    assert runs["unit"] == "events" and runs["methods"] == ["directory"]
    assert set(runs["runs"]) == {"run1", "run2"}
    assert runs["duplicate_files"] == {"run2/audit-copy.log": "run1/audit.log"}
    assert runs["runs"]["run1"]["events"] > 0 and runs["runs"]["run2"]["events"] > 0
    assert result.summary.status == "completed_with_warnings"
    assert all(set(f.evidence["runs"]) <= {"run1", "run2"} and f.evidence["runs"]
               for f in result.findings)
    report = build_report(store, result.summary.scan_id, Settings.from_env())
    assert report["scan"]["stats"]["runs"]["run_count"] == 2
    assert any("trùng nội dung" in item for item in report["limitations"])
    html = render_html(report)
    assert "Lần chạy (2, identified)" in html and "Sự kiện" in html


def test_log_runs_from_manifest_and_unknown(tmp_path: Path) -> None:
    log = (EX / "audit.log").read_bytes()
    manifest = json.dumps({"runs": {"lan-1": ["audit.log"]}}).encode()
    result = HuntScanService(None).scan_uploads([("audit.log", log), ("runs.json", manifest)])
    assert result.info["runs"]["runs"]["lan-1"]["files"] == ["audit.log"]
    assert result.info["runs"]["methods"] == ["manifest"]
    loose = HuntScanService(None).scan_uploads([("audit.log", log)])
    assert loose.info["runs"]["run_count_status"] == "unknown"
    with pytest.raises(HuntRejected):
        HuntScanService(None).scan_uploads([("audit.log", log), ("runs.json", b"[]")])
