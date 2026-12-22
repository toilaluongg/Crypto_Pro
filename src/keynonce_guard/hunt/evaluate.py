"""Evaluate hunting analytics (experiment E5) on the labelled corpus/hunt cases."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..deps.evaluate import _metrics
from ..metrics import confusion_ci
from .service import HuntScanService


def evaluate_hunt(corpus: Path) -> dict[str, Any]:
    manifest = json.loads((corpus / "manifest.json").read_text(encoding="utf-8"))
    rules = manifest["rules"]
    service = HuntScanService(None)
    counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    per_rule = {rule: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for rule in rules}
    per_source: dict[str, dict[str, int]] = {}
    cases = []
    for case in manifest["cases"]:
        folder = corpus / "cases" / case["case_id"]
        items = [(name, (folder / name).read_bytes()) for name in case["files"]]
        baseline = (folder / case["baseline"]).read_bytes() if case.get("baseline") else None
        result = service.scan_uploads(items, baseline)
        found = {f.rule_id for f in result.findings}
        expected = set(case["expected_rules"])
        source = per_source.setdefault(case["source"], {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
        for rule in rules:
            cell = ("tp" if rule in found else "fn") if rule in expected else (
                "fp" if rule in found else "tn")
            counts[cell] += 1
            per_rule[rule][cell] += 1
            source[cell] += 1
        cases.append({"case_id": case["case_id"], "label": case["label"],
                      "expected": sorted(expected), "found": sorted(found),
                      "events": result.info["event_count"],
                      "baseline": result.info["baseline"]["source"],
                      "passed": found == expected})
    return {
        "experiment": manifest["experiment"],
        "note": manifest["note"],
        "decision_unit": "(case, rule) pairs over KN021-KN025",
        "case_count": len(cases),
        "cases_passed": sum(c["passed"] for c in cases),
        "overall": {**_metrics(**counts), "ci95": confusion_ci(**counts)},
        "per_rule": {r: _metrics(**c) for r, c in per_rule.items()},
        "per_source": {s: _metrics(**c) for s, c in per_source.items()},
        "cases": cases,
    }
