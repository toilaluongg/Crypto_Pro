"""Ablation of the release assessment: does removing evidence ever make a build look better?

For each example build and each kind of input, drop that input and compare two gates: the plain
"worst analyser" gate of ``bundle-scan`` and the requirement-based gate of ``assess``. Results
describe the two project-owned packages only.
"""

from __future__ import annotations

import json
import sys
import tempfile
import zipfile
from dataclasses import replace
from pathlib import Path

from keynonce_guard.assessment import AssessmentService
from keynonce_guard.bundle import route
from keynonce_guard.config import Settings
from keynonce_guard.storage import EvidenceStore

ROOT = Path(__file__).parents[1]
KINDS = ("source", "config", "keys", "capture", "telemetry", "inventory", "log", "tests", "target")


def main() -> None:
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        settings = replace(Settings.from_env(), db_path=Path(tmp) / "db.sqlite", ai_enabled=False)
        service = AssessmentService(settings, EvidenceStore(settings.db_path))
        for version in ("1.4.0", "1.4.1"):
            package = ROOT / "examples" / "assessment" / f"release-{version}.zip"
            with zipfile.ZipFile(package) as archive:
                files = [(n, archive.read(n)) for n in sorted(archive.namelist())]
            for dropped in (None, *KINDS):
                kept = [(n, d) for n, d in files if route(n, d) != dropped]
                body = service.run(kept)
                rows.append({
                    "build": version, "dropped": dropped,
                    "worst_analyser_gate": service.bundles.scan_files(kept).gate["decision"],
                    "assessment_gate": body["gate"]["decision"],
                    "checks_without_evidence": [c["control_id"] for c in body["controls"]
                                                if c["status"] in ("missing_input", "partial")],
                    "contradictions": [x["id"] for x in body["contradictions"]]})
    ablated = [r for r in rows if r["dropped"]]
    out = {
        "scope": "2 project-owned builds x 9 dropped inputs, current OSV and KEV data",
        "pass_with_missing_input": {
            "worst_analyser_gate": sum(r["worst_analyser_gate"] == "PASS" for r in ablated),
            "assessment_gate": sum(r["assessment_gate"] == "PASS" for r in ablated),
            "cases": len(ablated)},
        "rows": rows,
        "limitations": "Two builds of one example service; not an accuracy estimate.",
    }
    text = json.dumps(out, indent=2) + "\n"
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
