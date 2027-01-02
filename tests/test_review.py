"""P0-REAL-04: human review in the evidence chain, before/after comparison and the CI contract."""

from __future__ import annotations

import json
import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from keynonce_guard import cli
from keynonce_guard.app import create_app
from keynonce_guard.config import Settings
from keynonce_guard.deps.service import DependencyScanService
from keynonce_guard.deps.vulndb import VulnStore
from keynonce_guard.report import build_report, release_gate, render_html, to_sarif
from keynonce_guard.review import (
    ReviewRejected,
    compare_scans,
    effective_review,
    gate_exit_code,
    record_review,
)
from keynonce_guard.storage import EvidenceStore

ROOT = Path(__file__).parents[1]
SBOM = ROOT / "examples" / "sbom"
SNAPSHOT = ROOT / "corpus" / "deps" / "vulndb"


def _no_network(url: str, body: bytes | None) -> bytes:
    raise AssertionError(f"unexpected network call to {url}")


def _setup(tmp_path: Path) -> tuple[DependencyScanService, EvidenceStore, Settings]:
    settings = replace(Settings.from_env(), db_path=tmp_path / "db.sqlite", ai_enabled=False,
                       offline=True)
    store = EvidenceStore(settings.db_path)
    vulns = VulnStore(tmp_path / "cache", fetch=_no_network, offline=True, seeds=(SNAPSHOT,))
    return DependencyScanService(settings, store, vulns=vulns), store, settings


def _scan(service: DependencyScanService, kind: str):
    return service.scan_uploads([(p.name, p.read_bytes())
                                 for p in sorted((SBOM / kind).iterdir())])


def _kev_finding(result):
    return next(f for f in result.findings
                if "CISA_KEV_KNOWN_EXPLOITED" in f.evidence["reason_codes"])


# ------------------------------------------------------------------ review in the chain
def test_review_is_appended_to_the_chain_without_editing_the_finding(tmp_path: Path) -> None:
    service, store, _ = _setup(tmp_path)
    result = _scan(service, "vulnerable")
    finding = _kev_finding(result)
    before = store.get_finding(finding.finding_id)
    record = record_review(store, finding.finding_id, "confirmed", "an.nguyen",
                           "Log4j reachable in the build")
    assert record.tool_id == "human-review" and record.record_digest
    assert store.verify_evidence_integrity()["valid"] is True
    assert store.get_finding(finding.finding_id) == before  # status/severity untouched
    review = effective_review(store.evidence_for_finding(finding.finding_id))
    assert review["decision"] == "confirmed" and review["reviewer"] == "an.nguyen"


def test_invalid_reviews_are_rejected(tmp_path: Path) -> None:
    service, store, _ = _setup(tmp_path)
    finding = _kev_finding(_scan(service, "vulnerable"))
    with pytest.raises(ReviewRejected):
        record_review(store, finding.finding_id, "accepted_risk", "a", "no expiry")
    with pytest.raises(ReviewRejected):
        record_review(store, finding.finding_id, "accepted_risk", "a", "too long",
                      (datetime.now(UTC) + timedelta(days=400)).date().isoformat())
    with pytest.raises(ReviewRejected):
        record_review(store, finding.finding_id, "waived", "a", "unknown decision")
    with pytest.raises(ReviewRejected):
        record_review(store, finding.finding_id, "fixed", "  ", "no reviewer")
    with pytest.raises(KeyError):
        record_review(store, "F-missing", "fixed", "a", "b")


def test_review_changes_the_gate_and_expired_risk_blocks_again(tmp_path: Path) -> None:
    service, store, settings = _setup(tmp_path)
    result = _scan(service, "vulnerable")
    scan_id = result.summary.scan_id
    assert build_report(store, scan_id, settings)["release_gate"]["decision"] == "FAIL"
    kev = [f for f in result.findings if "CISA_KEV_KNOWN_EXPLOITED" in f.evidence["reason_codes"]]
    expiry = (datetime.now(UTC) + timedelta(days=30)).date().isoformat()
    for f in kev:
        record_review(store, f.finding_id, "accepted_risk", "binh.tran", "WAF rule + patch "
                      "window", expiry)
    gate = build_report(store, scan_id, settings)["release_gate"]
    assert gate["decision"] == "CONDITIONAL"  # other findings are still open
    assert gate["reviewers"] == ["binh.tran"] and gate["reviewed"] == len(kev)
    # an accepted risk recorded 40 days ago with a 10-day window has expired
    past = datetime.now(UTC) - timedelta(days=40)
    for f in kev:
        record_review(store, f.finding_id, "accepted_risk", "binh.tran", "old waiver",
                      (past + timedelta(days=10)).date().isoformat(), now=past + timedelta(
                          seconds=1))
    report = build_report(store, scan_id, settings)
    # the newest review record decides; it carries a window that has already closed
    assert {f["review"]["decision"] for f in report["findings"] if f["review"]} == {"expired"}
    assert report["release_gate"]["decision"] == "FAIL"
    assert any("hết hạn" in r for r in report["release_gate"]["reasons"])
    html = render_html(report)
    assert "Duyệt: expired" in html and "binh.tran" in html


def test_gate_rules_with_reviews() -> None:
    def row(severity: str, status: str = "static_candidate", review: str | None = None) -> dict:
        return {"status": status, "severity": severity, "reason_codes": [],
                "review": {"decision": review, "reviewer": "r"} if review else None}

    assert release_gate([row("high", "dynamic_confirmed")], True, [])["decision"] == "FAIL"
    assert release_gate([row("high", "dynamic_confirmed", "false_positive")], True,
                        [])["decision"] == "PASS"
    assert release_gate([row("high", review="confirmed")], True, [])["decision"] == "FAIL"
    assert release_gate([row("medium", review="confirmed")], True, [])["decision"] == \
        "CONDITIONAL"
    assert release_gate([row("high", review="fixed"), row("low", review="accepted_risk")],
                        True, [])["decision"] == "PASS"
    gate = release_gate([row("high")], True, [])
    assert gate["decision"] == "CONDITIONAL" and gate["unreviewed_high"] == 1


def test_sarif_suppresses_reviewed_findings(tmp_path: Path) -> None:
    service, store, settings = _setup(tmp_path)
    result = _scan(service, "vulnerable")
    target = result.findings[0]
    record_review(store, target.finding_id, "false_positive", "chi.le", "not shipped")
    sarif = to_sarif(build_report(store, result.summary.scan_id, settings))
    suppressed = [r for r in sarif["runs"][0]["results"] if r.get("suppressions")]
    assert [r["properties"]["finding_id"] for r in suppressed] == [target.finding_id]
    assert suppressed[0]["suppressions"][0]["status"] == "accepted"


# ------------------------------------------------------------------ compare
def test_compare_vulnerable_to_hardened(tmp_path: Path) -> None:
    service, store, _ = _setup(tmp_path)
    before = _scan(service, "vulnerable").summary.scan_id
    after = _scan(service, "hardened").summary.scan_id
    diff = compare_scans(store, before, after)
    s = diff["summary"]
    assert s["new"] == 0 and s["persisting"] == 0
    assert s["fixed"] > 0
    # hardened has no pom.xml: Log4j/Bouncy Castle are gone because the file is gone
    unchecked = {x["subject"].split("@")[0] for x in diff["not_rechecked"]}
    assert any("log4j" in u for u in unchecked) and any("bouncycastle" in u for u in unchecked)
    assert all(x["location"].startswith("pom.xml") for x in diff["not_rechecked"])
    assert not any(x["location"].startswith("pom.xml") for x in diff["fixed"])
    assert diff["files"]["baseline_only"] == ["pom.xml"]
    assert any("chưa được xác minh" in w for w in diff["warnings"])
    # persisting when the same input is scanned again
    again = compare_scans(store, before, _scan(service, "vulnerable").summary.scan_id)
    assert again["summary"]["fixed"] == 0 and again["summary"]["persisting"] > 0


def test_compare_refuses_mismatched_scans(tmp_path: Path) -> None:
    service, store, _ = _setup(tmp_path)
    sbom = _scan(service, "vulnerable").summary.scan_id
    from keynonce_guard.hunt.service import HuntScanService

    hunt = HuntScanService(store).scan_uploads(
        [("audit.log", (ROOT / "examples" / "hunt" / "audit.log").read_bytes())]).summary.scan_id
    with pytest.raises(ValueError):
        compare_scans(store, sbom, hunt)
    with pytest.raises(ValueError):
        compare_scans(store, sbom, sbom)
    with pytest.raises(KeyError):
        compare_scans(store, sbom, "SB-missing")


# ------------------------------------------------------------------ CI
def test_gate_exit_code_contract() -> None:
    assert gate_exit_code("FAIL", "FAIL") == 1
    assert gate_exit_code("CONDITIONAL", "FAIL") == 0
    assert gate_exit_code("CONDITIONAL", "CONDITIONAL") == 1
    assert gate_exit_code("PASS", "CONDITIONAL") == 0
    with pytest.raises(ValueError):
        gate_exit_code("FAIL", "WARN")


def _run_ci(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *argv: str) -> int:
    monkeypatch.setenv("KEYNONCE_DB_PATH", str(tmp_path / "ci.sqlite"))
    monkeypatch.setenv("KNG_OFFLINE", "1")
    monkeypatch.chdir(ROOT)  # the dependency service finds the pinned snapshot from here
    monkeypatch.setattr(sys, "argv", ["keynonce-guard", "ci", *argv])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    return int(exc.value.code)


def test_ci_exit_codes_and_sarif(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                 capsys: pytest.CaptureFixture[str]) -> None:
    sarif = tmp_path / "out.sarif"
    assert _run_ci(monkeypatch, tmp_path, str(SBOM / "vulnerable"), "--offline",
                   "--sarif", str(sarif)) == 1
    doc = json.loads(sarif.read_text(encoding="utf-8"))
    assert doc["version"] == "2.1.0" and doc["runs"][0]["results"]
    assert json.loads(capsys.readouterr().out)["gate"]["decision"] == "FAIL"
    assert _run_ci(monkeypatch, tmp_path, str(SBOM / "hardened"), "--offline") == 0
    assert _run_ci(monkeypatch, tmp_path, str(SBOM / "hardened"), "--offline",
                   "--fail-on", "CONDITIONAL") == 1
    empty = tmp_path / "empty"
    empty.mkdir()
    assert _run_ci(monkeypatch, tmp_path, str(empty)) == 2


# ------------------------------------------------------------------ API
def test_api_review_and_compare(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(ROOT)
    settings = replace(Settings.from_env(), db_path=tmp_path / "db.sqlite", ai_enabled=False,
                       offline=True)
    client = TestClient(create_app(settings))

    def upload(kind: str) -> dict:
        files = [("files", (p.name, p.read_bytes())) for p in sorted((SBOM / kind).iterdir())]
        response = client.post("/api/v1/sbom/scans", files=files)
        assert response.status_code == 201, response.text
        return response.json()

    before, after = upload("vulnerable"), upload("hardened")
    finding_id = before["findings"][0]["finding_id"]
    url = f"/api/v1/findings/{finding_id}/review"
    ok = client.post(url, json={"decision": "fixed", "reviewer": "dung.pham",
                                "reason": "upgraded in PR 42"})
    assert ok.status_code == 201 and ok.json()["review"]["decision"] == "fixed"
    assert client.post(url, json={"decision": "accepted_risk", "reviewer": "x",
                                  "reason": "y"}).status_code == 400
    assert client.post("/api/v1/findings/F-missing/review",
                       json={"decision": "fixed", "reviewer": "x", "reason": "y"}
                       ).status_code == 404
    assert client.get("/api/v1/evidence/integrity").json()["valid"] is True
    report = client.get(f"/api/v1/scans/{before['summary']['scan_id']}/report").json()
    assert "dung.pham" in report["release_gate"]["reviewers"]
    diff = client.get("/api/v1/compare", params={
        "baseline": before["summary"]["scan_id"], "rescan": after["summary"]["scan_id"]})
    assert diff.status_code == 200 and diff.json()["summary"]["fixed"] > 0
    assert client.get("/api/v1/compare", params={"baseline": "SB-x", "rescan": "SB-y"}
                      ).status_code == 404


def test_two_findings_of_one_rule_in_one_file_are_counted_apart(tmp_path: Path) -> None:
    from keynonce_guard.service import ScanService

    _, store, settings = _setup(tmp_path)
    head = b"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nimport os\n"
    first = b"a = AESGCM(b'0123456789abcdef').encrypt(os.urandom(12), b'x', None)\n"
    second = b"b = AESGCM(b'fedcba9876543210').encrypt(os.urandom(12), b'x', None)\n"

    def scan(source: bytes) -> str:
        return ScanService(settings, store).scan_upload("app.py", source).summary.scan_id

    diff = compare_scans(store, scan(head + first + second), scan(head + second))
    assert diff["summary"] == {"fixed": 1, "new": 0, "persisting": 1, "not_rechecked": 0}
