"""Do the CWE scores come from descriptions written from one template?

    python ml/near_duplicates.py CVE_CWE_2025.csv docs/evidence/cwe

`data.load` removes texts that differ only in numbers. This goes further: each test description
is compared with every training description (cosine of TF-IDF word 1-2 grams), and every model's
predictions are scored separately on the test records that have a close neighbour in training and
on those that have none. Writes ``near_duplicates.json`` beside the predictions.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
from evaluate_cwe import interval, macro_f1
from sklearn.feature_extraction.text import TfidfVectorizer

from data import load

CLOSE = (0.5, 0.8)  # a near neighbour at a loose and at a strict similarity


def main() -> None:
    splits, _ = load(Path(sys.argv[1]))
    folder = Path(sys.argv[2])
    vectoriser = TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True)
    train = vectoriser.fit_transform([t for _, t, _ in splits["train"]])
    test = vectoriser.transform([t for _, t, _ in splits["test"]])
    nearest = (test @ train.T).max(axis=1).toarray().ravel()  # rows are unit length
    records = [cve for cve, _, _ in splits["test"]]
    names = sorted({c for part in splits.values() for _, _, c in part})
    index = {c: i for i, c in enumerate(names)}
    gold = np.array([index[c] for _, _, c in splits["test"]])
    out: dict = {"test_records": len(records), "similarity": {}}
    for limit in CLOSE:
        far = nearest < limit
        models = {}
        for path in sorted(folder.glob("cwe-*.json")):
            run = json.loads(path.read_text(encoding="utf-8"))
            assert [row[0] for row in run["test"]] == records, f"{path.name}: another test set"
            guess = np.array([index[row[2]] for row in run["test"]])
            models[run["model"]] = {
                part: {"accuracy": float((guess[mask] == gold[mask]).mean()),
                       "macro_f1": macro_f1(gold[mask], guess[mask], len(names)),
                       "ci95": interval(gold[mask], guess[mask], len(names))}
                for part, mask in (("novel", far), ("near_training", ~far))}
        out["similarity"][str(limit)] = {"novel": int(far.sum()),
                                         "near_training": int((~far).sum()), "models": models}
    (folder / "near_duplicates.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    for limit, part in out["similarity"].items():
        print(f"ngưỡng {limit}: {part['novel']} mới, {part['near_training']} gần tập huấn luyện")
        for name, row in part["models"].items():
            print(f"  {name:18} acc mới {row['novel']['accuracy']:.3f}  "
                  f"gần {row['near_training']['accuracy']:.3f}")


if __name__ == "__main__":
    main()
