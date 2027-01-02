"""Average the saved DistilBERT seeds and mix them with TF-IDF.

    python ml/ensemble.py CVE_CWE_2025.csv docs/evidence/cwe MODEL_DIR MODEL_DIR MODEL_DIR

The single number that is chosen, the weight of DistilBERT against TF-IDF, is the one with the best
macro-F1 on 2023. Writes ``cwe-ensemble.json`` in the format of the other models, so that
`evaluate_cwe.py` compares it with them. The ensemble was thought of after TF-IDF and single
DistilBERT runs had been scored on the test years, which the file records.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import torch
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score
from sklearn.pipeline import make_pipeline, make_union
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from data import CLASSES, SHA256, URL, load

LABELS = sorted(CLASSES)


def from_saved(folder: Path, texts: list[str]) -> np.ndarray:
    tokenizer = AutoTokenizer.from_pretrained(folder)
    model = AutoModelForSequenceClassification.from_pretrained(folder).eval()
    assert [model.config.id2label[i] for i in range(len(LABELS))] == LABELS, folder
    out = []
    with torch.no_grad():
        for i in range(0, len(texts), 64):
            batch = tokenizer(texts[i:i + 64], truncation=True, max_length=128, padding=True,
                              return_tensors="pt")
            out.append(model(**batch).logits.softmax(-1))
    return torch.cat(out).numpy()


def main() -> None:
    splits, left_out = load(Path(sys.argv[1]))
    folder, saved = Path(sys.argv[2]), [Path(p) for p in sys.argv[3:]]
    train = splits["train"]
    held = [t for _, t, _ in splits["validation"]]
    test = [t for _, t, _ in splits["test"]]
    held_gold = [c for _, _, c in splits["validation"]]

    linear = make_pipeline(
        make_union(TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True),
                   TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3,
                                   sublinear_tf=True)),
        LogisticRegression(C=json.loads((folder / "cwe-tfidf.json").read_text())["C"],
                           max_iter=3000))
    linear.fit([t for _, t, _ in train], [c for _, _, c in train])
    assert list(linear.classes_) == LABELS
    parts = {"tfidf": (linear.predict_proba(held), linear.predict_proba(test))}
    each = [(from_saved(m, held), from_saved(m, test)) for m in saved]
    parts["bert"] = tuple(np.mean([e[k] for e in each], axis=0) for k in (0, 1))

    def mixed(weight: float, k: int) -> np.ndarray:
        return weight * parts["bert"][k] + (1 - weight) * parts["tfidf"][k]

    def score(weight: float) -> float:
        guess = [LABELS[i] for i in mixed(weight, 0).argmax(-1)]
        return float(f1_score(held_gold, guess, average="macro"))

    weights = {round(w, 1): score(w) for w in np.linspace(0, 1, 11)}
    weight = max(weights, key=weights.get)
    probability, validation = mixed(weight, 1), mixed(weight, 0)
    (folder / "cwe-ensemble.json").write_text(json.dumps({
        "model": "ensemble", "source": URL, "sha256": SHA256, "left_out": left_out,
        "split_sizes": {k: len(v) for k, v in splits.items()}, "seconds": 0,
        "members": {"distilbert_seeds": len(saved), "tfidf": 1},
        "bert_weight": weight, "validation_macro_f1_by_weight": weights,
        "added_after_test_scores_were_seen": True,
        "validation_gold": held_gold,
        "validation": [(LABELS[r.argmax()], float(r.max())) for r in validation],
        "test": [[cve, gold, LABELS[r.argmax()], round(float(r.max()), 4)]
                 for (cve, _, gold), r in zip(splits["test"], probability, strict=True)]}),
        encoding="utf-8")
    print(f"weight {weight}, validation macro-F1 {weights[weight]:.3f}")


if __name__ == "__main__":
    main()
