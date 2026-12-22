"""Evaluate CVE applicability (experiment E4): version-aware local engine vs name-only baseline.

Every (package version, advisory of that package) pair is one decision. The label is whether the
OSV service reports the advisory for that exact version; versions where an advisory is fixed are
the hard negatives of the same product family.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from ..metrics import confusion_ci
from .inventory import Component
from .vulndb import VulnStore, assess


def _metrics(tp: int, fp: int, fn: int, tn: int) -> dict[str, Any]:
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return {"pairs": tp + fp + fn + tn, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
            "mcc": round((tp * tn - fp * fn) / denom, 4) if denom else None,
            "false_linkage_rate": round(fp / (tp + fp), 4) if tp + fp else 0.0}


def evaluate_dependencies(corpus: Path) -> dict[str, Any]:
    manifest = json.loads((corpus / "manifest.json").read_text(encoding="utf-8"))
    store = VulnStore(corpus / "vulndb", offline=True)
    counts = {"version_aware": [0, 0, 0, 0], "name_only": [0, 0, 0, 0]}
    errors: list[dict[str, Any]] = []
    per_ecosystem: dict[str, list[int]] = {}
    for package in manifest["packages"]:
        eco, name = package["ecosystem"], package["name"]
        for version, truth_ids in package["osv_affected_by_version"].items():
            truth = set(truth_ids)
            component = Component(eco, name, version, "manifest.json")
            for vuln_id in package["advisories"]:
                wrapped = store.record(vuln_id)
                item = assess(component, wrapped, {}) if wrapped else None
                predicted = bool(item and item.match == "applicable")
                label = vuln_id in truth
                index = (0 if predicted else 2) if label else (1 if predicted else 3)
                counts["version_aware"][index] += 1
                per_ecosystem.setdefault(eco, [0, 0, 0, 0])[index] += 1
                counts["name_only"][0 if label else 1] += 1
                if predicted != label and len(errors) < 50:
                    errors.append({"package": f"{eco}:{name}", "version": version,
                                   "advisory": vuln_id, "label": label, "predicted": predicted})
    return {
        "evaluator": "keynonce-guard dependency applicability (E4)",
        "corpus_retrieved_at": manifest["retrieved_at"],
        "oracle": manifest["oracle"],
        "packages": len(manifest["packages"]),
        "version_aware": {**_metrics(*counts["version_aware"]),
                          "ci95": confusion_ci(*counts["version_aware"])},
        "name_only_baseline": {**_metrics(*counts["name_only"]),
                               "ci95": confusion_ci(*counts["name_only"])},
        "version_aware_by_ecosystem": {k: _metrics(*v) for k, v in sorted(per_ecosystem.items())},
        "disagreements": errors,
        "note": manifest["note"],
    }
