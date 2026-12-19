"""Evaluate the capture detectors against corpus/pcap/manifest.json."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from ..config import Settings
from .service import CaptureScanService


def _metrics(rows: list[dict]) -> dict[str, float | int]:
    tp = sum(len(set(r["observed"]) & set(r["expected"])) for r in rows)
    fp = sum(len(set(r["observed"]) - set(r["expected"])) for r in rows)
    fn = sum(len(set(r["expected"]) - set(r["observed"])) for r in rows)
    tn = sum(1 for r in rows if not r["expected"] and not r["observed"])
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"cases": len(rows), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1}


def evaluate_captures(corpus: Path, settings: Settings | None = None) -> dict:
    settings = settings or Settings.from_env()
    service = CaptureScanService(settings, None)
    manifest = json.loads((corpus / "manifest.json").read_text(encoding="utf-8"))
    rows = []
    for case in manifest["cases"]:
        items = []
        for rel in case["captures"] + case["keylogs"]:
            data = (corpus / rel).read_bytes()
            digest = "sha256:" + hashlib.sha256(data).hexdigest()
            if case["sha256"].get(rel) != digest:
                raise ValueError(f"{case['case_id']}: digest mismatch for {rel}")
            name = rel if rel in case["captures"] else f"{Path(rel).stem}.keylog"
            items.append((name, data))
        result = service.scan_uploads(items)
        observed = sorted({f.rule_id for f in result.findings})
        rows.append({
            "case_id": case["case_id"],
            "split": case["split"],
            "label_source": case["label_source"],
            "expected": case["expected_rules"],
            "observed": observed,
            "passed": observed == case["expected_rules"],
            "tls_sessions": result.stats.tls_sessions,
            "tls_decrypted": result.stats.tls_decrypted,
        })
    splits = sorted({r["split"] for r in rows})
    return {
        "evaluator": "capture-corpus",
        "metrics_by_split": {s: _metrics([r for r in rows if r["split"] == s]) for s in splits},
        "ground_truth_note": "Only lab splits have injected-flaw ground truth; public-regression "
        "labels are protocol facts awaiting independent review. Controlled-corpus results do not "
        "imply production accuracy.",
        "cases": rows,
    }
