"""Shared evaluation metrics: rule-level micro P/R/F1, per-rule and macro-F1, case-level MCC, and
95% confidence intervals (Wilson score for proportions, seeded percentile bootstrap for F1/MCC).

The intervals describe sampling uncertainty on *this* corpus only; they are not a claim about
accuracy on other code or production systems."""

from __future__ import annotations

import math
import random
from collections.abc import Callable, Iterable, Sequence

Z95 = 1.959963984540054
BOOTSTRAP_SEED = 219
DEGENERATE_NOTE = ("sampling uncertainty on this corpus only; with no observed error the bootstrap "
                   "collapses to the point estimate, so read the Wilson bounds")


def _prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return precision, recall, f1


def wilson_interval(k: int, n: int, z: float = Z95) -> list[float] | None:
    """Wilson score interval for k successes out of n; None when n == 0."""
    if n <= 0:
        return None
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


def _mcc(tp: int, fp: int, fn: int, tn: int) -> float | None:
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return (tp * tn - fp * fn) / denom if denom else None


def _f1(tp: int, fp: int, fn: int) -> float:
    return _prf(tp, fp, fn)[2]


def _percentile(values: Sequence[float], q: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(q * (len(ordered) - 1))))
    return round(ordered[index], 4)


def bootstrap_ci(items: Sequence[object], statistic: Callable[[Sequence[object]], float | None],
                 resamples: int = 1000, seed: int = BOOTSTRAP_SEED) -> list[float] | None:
    """Seeded percentile bootstrap (2.5%, 97.5%) of `statistic` over resampled items.
    Resamples where the statistic is undefined are skipped; None if too few remain."""
    if not items:
        return None
    rng = random.Random(seed)
    values = []
    for _ in range(resamples):
        sample = [items[rng.randrange(len(items))] for _ in items]
        value = statistic(sample)
        if value is not None:
            values.append(value)
    if len(values) < resamples // 2:
        return None
    return [_percentile(values, 0.025), _percentile(values, 0.975)]


def confusion_ci(tp: int, fp: int, fn: int, tn: int, *, resamples: int = 1000) -> dict:
    """95% intervals for a binary confusion matrix (one decision per item)."""
    items = ["tp"] * tp + ["fp"] * fp + ["fn"] * fn + ["tn"] * tn

    def stat(fn_: Callable[..., float | None]) -> Callable[[Sequence[object]], float | None]:
        return lambda s: fn_(*(s.count(k) for k in ("tp", "fp", "fn", "tn")))
    return {
        "method": "Wilson score (precision/recall/specificity); seeded percentile bootstrap "
                  f"(F1/MCC, {resamples} resamples, seed {BOOTSTRAP_SEED})",
        "precision": wilson_interval(tp, tp + fp),
        "recall": wilson_interval(tp, tp + fn),
        "specificity": wilson_interval(tn, tn + fp),
        "f1": bootstrap_ci(items, stat(lambda a, b, c, _d: _f1(a, b, c)), resamples),
        "mcc": bootstrap_ci(items, stat(_mcc), resamples),
        "note": DEGENERATE_NOTE,
    }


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
    def rule_f1(sample: Sequence[object]) -> float:
        counts = [0, 0, 0]
        for row in sample:
            e, o = set(row["expected"]), set(row["observed"])  # type: ignore[index]
            counts[0] += len(e & o)
            counts[1] += len(o - e)
            counts[2] += len(e - o)
        return _f1(*counts)

    def case_mcc(sample: Sequence[object]) -> float | None:
        c = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
        for row in sample:
            e, o = bool(row["expected"]), bool(row["observed"])  # type: ignore[index]
            c[("t" if e == o else "f") + ("p" if o else "n")] += 1
        return _mcc(c["tp"], c["fp"], c["fn"], c["tn"])
    ci95 = {
        "method": "Wilson score (micro precision/recall over rule decisions); seeded percentile "
                  f"bootstrap over cases (F1, case-level MCC; 1000 resamples, seed {BOOTSTRAP_SEED})",
        "precision": wilson_interval(tp, tp + fp),
        "recall": wilson_interval(tp, tp + fn),
        "f1": bootstrap_ci(rows, rule_f1),
        "case_mcc": bootstrap_ci(rows, case_mcc),
        "note": DEGENERATE_NOTE + "; labels are not blind-reviewed",
    }
    return {
        "cases": len(rows), "tp": tp, "fp": fp, "fn": fn, "tn": tn, "ci95": ci95,
        "precision": precision, "recall": recall, "f1": f1,
        "macro_f1": macro_f1,
        "case_level": {**case, "mcc": mcc,
                       "mcc_note": None if denominator else
                       "MCC undefined: a case-level confusion row/column is empty"},
        "per_rule": rule_table,
    }
