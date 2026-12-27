"""The 60 short flaws written from the course review: what is found, and what is left out on purpose."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from keynonce_guard.config import Settings
from keynonce_guard.ingest import SourceFile
from keynonce_guard.service import ScanService
from keynonce_guard.storage import EvidenceStore

ROOT = Path(__file__).resolve().parents[1]
CASES = json.loads((ROOT / "corpus/course/cases.json").read_text("utf-8"))["cases"]


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_course_case(case: dict, tmp_path: Path) -> None:
    settings = Settings(tmp_path / "db.sqlite", False, "", "", "", 1)
    service = ScanService(settings, EvidenceStore(settings.db_path))

    def reasons(text: str) -> set[str]:
        return {r for f in service.scan_sources([SourceFile(case["file"], text)]).findings
                for r in f.evidence["reason_codes"]}

    assert reasons(case["source"]) == set(case["wanted"])
    assert bool(case["wanted"]) != bool(case.get("why_not"))
    if "fixed" in case:
        assert reasons(case["fixed"]) == set()


def test_the_report_counts_the_cases() -> None:
    report = (ROOT / "docs/report/BAO_CAO.md").read_text("utf-8")
    found, before = sum(bool(c["wanted"]) for c in CASES), sum(c["found_before"] for c in CASES)
    assert f"{found}/{len(CASES)}" in report and f"{before}/{len(CASES)}" in report
