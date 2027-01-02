"""P0-REAL-04: human review in the evidence chain, before/after comparison and the CI contract."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from keynonce_guard.config import Settings
from keynonce_guard.deps.service import DependencyScanService
from keynonce_guard.deps.vulndb import VulnStore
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
    return result.findings[0]  # a vulnerable cryptography library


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






# ------------------------------------------------------------------ API


