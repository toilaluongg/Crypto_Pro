"""Shared evaluation metrics: rule-level micro P/R/F1, per-rule and macro-F1, case-level MCC."""

from __future__ import annotations

import math
from collections.abc import Iterable


def _prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return precision, recall, f1


def compute_metrics(rows: Iterable[dict]) -> dict:
    """rows: dicts with 'expected' and 'observed' rule-id collections, one per case."""
    rows = list(rows)
    tp = fp = fn = tn = 0
    per_rule: dict[str, dict[str, int]] = {}
    case = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for row in rows:
        expected, observed = set(row["expected"]), set(row["observed"])
        tp += len(expected & observed)
        fp += len(observed - expected)
        fn += len(expected - observed)
        if not expected and not observed:
            tn += 1
        for rule in expected | observed:
            stats = per_rule.setdefault(rule, {"tp": 0, "fp": 0, "fn": 0})
            stats["tp" if rule in expected and rule in observed
                  else "fp" if rule in observed else "fn"] += 1
        key = ("t" if bool(expected) == bool(observed) else "f") + (
            "p" if observed else "n")
        case[key] += 1
    precision, recall, f1 = _prf(tp, fp, fn)
    rule_table = {}
    for rule, stats in sorted(per_rule.items()):
        p, r, f = _prf(stats["tp"], stats["fp"], stats["fn"])
        rule_table[rule] = {**stats, "precision": p, "recall": r, "f1": f}
    macro_f1 = (sum(v["f1"] for v in rule_table.values()) / len(rule_table)
                if rule_table else 1.0)
    denominator = math.sqrt(
        (case["tp"] + case["fp"]) * (case["tp"] + case["fn"])
        * (case["tn"] + case["fp"]) * (case["tn"] + case["fn"])
    )
    mcc = ((case["tp"] * case["tn"] - case["fp"] * case["fn"]) / denominator
           if denominator else None)
    return {
        "cases": len(rows), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision, "recall": recall, "f1": f1,
        "macro_f1": macro_f1,
        "case_level": {**case, "mcc": mcc,
                       "mcc_note": None if denominator else
                       "MCC undefined: a case-level confusion row/column is empty"},
        "per_rule": rule_table,
    }
