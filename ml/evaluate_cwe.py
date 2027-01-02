"""Compare the CWE classifiers from the per-record predictions that `train_cwe.py` wrote.

    python ml/evaluate_cwe.py docs/evidence/cwe

Accuracy and macro-F1 with a bootstrap interval over the test records, an exact McNemar test of
each model against TF-IDF, and what each model keeps when it may refuse: the confidence threshold
is the lowest one that reaches the target accuracy on 2023, and is then applied to 2024-2025.
Writes ``summary.json`` beside the predictions. Needs numpy only.
"""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path

import numpy as np

TARGET = 0.80  # accuracy wanted from the answers a model does give
REFERENCE = "tfidf"
# CWE entries that describe neighbouring things. This grouping was added after the confusions were
# seen, so the family score explains the errors; it is not a second result to claim.
FAMILIES = [("CWE-259", "CWE-321", "CWE-798"), ("CWE-330", "CWE-331", "CWE-338"),
            ("CWE-326", "CWE-327", "CWE-916"), ("CWE-311", "CWE-312", "CWE-319"),
            ("CWE-345", "CWE-347", "CWE-354"), ("CWE-295",), ("CWE-208",)]


def macro_f1(gold: np.ndarray, guess: np.ndarray, classes: int) -> float:
    """Mean F1 over the classes present in `gold`."""
    hit = np.bincount(gold[gold == guess], minlength=classes)
    of_gold = np.bincount(gold, minlength=classes)
    of_guess = np.bincount(guess, minlength=classes)
    present = of_gold > 0
    return float((2 * hit[present] / (of_gold[present] + of_guess[present])).mean())


def interval(gold, guess, classes, resamples: int = 2000) -> dict:
    rng = np.random.default_rng(0)
    draws = [rng.integers(0, len(gold), len(gold)) for _ in range(resamples)]
    return {name: [float(q) for q in np.percentile([score(d) for d in draws], [2.5, 97.5])]
            for name, score in (
                ("accuracy", lambda d: (gold[d] == guess[d]).mean()),
                ("macro_f1", lambda d: macro_f1(gold[d], guess[d], classes)))}


def mcnemar(first: np.ndarray, second: np.ndarray) -> dict:
    """Exact two-sided test on the records that only one of the two gets right."""
    only_first, only_second = int((first & ~second).sum()), int((second & ~first).sum())
    n = only_first + only_second
    tail = sum(math.comb(n, i) for i in range(min(only_first, only_second) + 1)) / 2**n
    return {"only_this_right": only_first, "only_reference_right": only_second,
            "p_value": min(1.0, 2 * tail) if n else 1.0}


def threshold_for(confidence: np.ndarray, right: np.ndarray) -> float | None:
    order = np.argsort(-confidence)
    precision = np.cumsum(right[order]) / np.arange(1, len(order) + 1)
    # at least 20 answers, so that a lucky first few do not set the threshold
    enough = [i for i in range(19, len(order)) if precision[i] >= TARGET]
    return float(confidence[order][enough[-1]]) if enough else None


def main() -> None:
    folder = Path(sys.argv[1])
    runs = {r["model"]: r for r in
            (json.loads(p.read_text()) for p in sorted(folder.glob("cwe-*.json")))}
    first = next(iter(runs.values()))
    classes = sorted({g for _, g, _, _ in first["test"]} | set(first["validation_gold"])
                     | {guess for r in runs.values() for _, _, guess, _ in r["test"]})
    index = {c: i for i, c in enumerate(classes)}
    records = [cve for cve, *_ in first["test"]]
    gold = np.array([index[g] for _, g, _, _ in first["test"]])
    family = np.array([next(n for n, f in enumerate(FAMILIES) if c in f) for c in classes])
    right, out = {}, {}
    for name, run in runs.items():
        assert [row[0] for row in run["test"]] == records, f"{name}: another test set"
        guess = np.array([index[row[2]] for row in run["test"]])
        right[name] = guess == gold
        out[name] = {"accuracy": float(right[name].mean()),
                     "macro_f1": macro_f1(gold, guess, len(classes)),
                     "ci95": interval(gold, guess, len(classes)),
                     "family_accuracy": float((family[guess] == family[gold]).mean()),
                     "seconds": run["seconds"]}
        if "validation" in run:
            held = np.array([v[1] for v in run["validation"]])
            held_right = np.array([v[0] == g for v, g in
                                   zip(run["validation"], run["validation_gold"], strict=True)])
            cut = threshold_for(held, held_right)
            if cut is not None:
                kept = np.array([row[3] for row in run["test"]]) >= cut
                out[name]["with_refusal"] = {
                    "threshold": cut, "answered": float(kept.mean()),
                    "accuracy_when_answered":
                        float(right[name][kept].mean()) if kept.any() else None}
    for name, row in out.items():
        if name != REFERENCE and REFERENCE in right:
            row[f"against_{REFERENCE}"] = mcnemar(right[name], right[REFERENCE])
    seeds = [v for k, v in out.items() if k.startswith("distilbert")]
    summary = {"test_records": len(records), "classes": len(classes), "target": TARGET,
               "models": out}
    if len(seeds) > 1:
        summary["distilbert_over_seeds"] = {
            key: {"mean": float(np.mean([s[key] for s in seeds])),
                  "sd": float(np.std([s[key] for s in seeds], ddof=1)), "seeds": len(seeds)}
            for key in ("accuracy", "macro_f1")}
    per_class = {}
    for name, run in runs.items():
        guess = np.array([index[row[2]] for row in run["test"]])
        per_class[name] = {c: {"records": int((gold == i).sum()),
                               "recall": float((guess[gold == i] == i).mean())}
                           for c, i in index.items() if (gold == i).any()}
    summary["recall_per_class"] = per_class
    (folder / "summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    for name, row in sorted(out.items(), key=lambda x: x[1]["macro_f1"]):
        low, high = row["ci95"]["macro_f1"]
        print(f"{name:18} acc {row['accuracy']:.3f}  macro-F1 {row['macro_f1']:.3f} "
              f"[{low:.3f}, {high:.3f}]  {row.get('with_refusal', '')}")


if __name__ == "__main__":
    main()
