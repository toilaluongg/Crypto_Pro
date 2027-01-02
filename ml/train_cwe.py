"""Train and measure the CWE classifiers on the time split of `data.py`.

    python ml/train_cwe.py CVE_CWE_2025.csv --out docs/evidence --models keywords tfidf
    python ml/train_cwe.py CVE_CWE_2025.csv --out docs/evidence --models distilbert --seed 1

Four models, same split: the most common class, hand-written keywords, TF-IDF with logistic
regression, and a DistilBERT encoder fine-tuned here. Every choice (C, epoch) is made on 2023;
2024-2025 is scored once per model. Predictions are written per record so that the numbers can be
checked again.
"""

from __future__ import annotations

import argparse
import json
import re
import time
from collections import Counter
from pathlib import Path

from data import CLASSES, SHA256, URL, load

BASE_MODEL = "distilbert-base-uncased"
KEYWORDS = [  # written from the CWE names before the test split was scored; first match wins
    ("CWE-321", r"hard.?coded [\w ]{0,20}(key|secret)"),
    ("CWE-259", r"hard.?coded password"),
    ("CWE-798", r"hard.?coded|default (credential|password)"),
    ("CWE-295", r"certificate|man.in.the.middle|x\.?509"),
    ("CWE-347", r"signature|signed"),
    ("CWE-208", r"timing|side.channel"),
    ("CWE-916", r"password hash|unsalted|salt"),
    ("CWE-338", r"prng|pseudo.?random|math\.random|mt_rand"),
    ("CWE-331", r"entropy"),
    ("CWE-330", r"random|predictable|guess"),
    ("CWE-319", r"clear.?text|plain.?text|unencrypted"),
    ("CWE-312", r"stor(e|es|ed|age)"),
    ("CWE-327", r"md5|sha.?1|\bdes\b|rc4|ecb|broken|risky"),
    ("CWE-326", r"weak|strength|key length|bits"),
    ("CWE-354", r"integrity|checksum"),
    ("CWE-345", r"authentic|verif|spoof"),
    ("CWE-311", r"encrypt"),
]


def keywords(train, texts):
    common = Counter(c for _, _, c in train).most_common(1)[0][0]
    return [next((c for c, p in KEYWORDS if re.search(p, t.lower())), common) for t in texts], None


def majority(train, texts):
    common = Counter(c for _, _, c in train).most_common(1)[0][0]
    return [common] * len(texts), None


def tfidf(splits):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import f1_score
    from sklearn.pipeline import make_pipeline, make_union

    x, y = [t for _, t, _ in splits["train"]], [c for _, _, c in splits["train"]]
    vx = [t for _, t, _ in splits["validation"]]
    vy = [c for _, _, c in splits["validation"]]
    best = None
    for c in (1.0, 4.0, 16.0, 64.0, 256.0):
        model = make_pipeline(
            make_union(TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True),
                       TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3,
                                       sublinear_tf=True)),
            LogisticRegression(C=c, max_iter=3000))
        model.fit(x, y)
        score = f1_score(vy, model.predict(vx), average="macro")
        if best is None or score > best[0]:
            best = (score, c, model)
    _, c, model = best
    test = [t for _, t, _ in splits["test"]]
    probability = model.predict_proba(test)
    picked = [str(model.classes_[row.argmax()]) for row in probability]
    held = model.predict_proba(vx)
    return picked, [float(r.max()) for r in probability], {
        "C": c, "validation_macro_f1": best[0],
        "validation": [(str(model.classes_[r.argmax()]), float(r.max())) for r in held]}


def distilbert(splits, seed: int, epochs: int, save: Path | None):
    import numpy as np
    import torch
    from sklearn.metrics import f1_score
    from transformers import (
        AutoModelForSequenceClassification,
        AutoTokenizer,
        get_linear_schedule_with_warmup,
    )

    torch.manual_seed(seed)
    rng = np.random.default_rng(seed)
    labels = sorted(CLASSES)
    tokenizer = AutoTokenizer.from_pretrained(BASE_MODEL)
    model = AutoModelForSequenceClassification.from_pretrained(BASE_MODEL, num_labels=len(labels))
    batch_size, length = 16, 128

    def encode(texts):
        return tokenizer(texts, truncation=True, max_length=length, padding=True,
                         return_tensors="pt")

    def predict(rows):
        model.eval()
        out = []
        with torch.no_grad():
            for i in range(0, len(rows), 64):
                out.append(model(**encode([t for _, t, _ in rows[i:i + 64]])).logits.softmax(-1))
        return torch.cat(out)

    train = splits["train"]
    steps = epochs * ((len(train) + batch_size - 1) // batch_size)
    optimizer = torch.optim.AdamW(model.parameters(), lr=5e-5, weight_decay=0.01)
    schedule = get_linear_schedule_with_warmup(optimizer, steps // 10, steps)
    best, history = None, []
    gold = [labels.index(c) for _, _, c in splits["validation"]]
    for epoch in range(1, epochs + 1):
        model.train()
        order = rng.permutation(len(train))
        total, started = 0.0, time.time()
        for i in range(0, len(train), batch_size):
            batch = [train[j] for j in order[i:i + batch_size]]
            out = model(**encode([t for _, t, _ in batch]),
                        labels=torch.tensor([labels.index(c) for _, _, c in batch]))
            out.loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            schedule.step()
            optimizer.zero_grad()
            total += float(out.loss) * len(batch)
            if (i // batch_size) % 50 == 0:
                print(f"epoch {epoch} step {i // batch_size} loss {float(out.loss):.3f} "
                      f"{time.time() - started:.0f}s", flush=True)
        score = f1_score(gold, predict(splits["validation"]).argmax(-1).numpy(), average="macro")
        history.append({"epoch": epoch, "train_loss": total / len(train),
                        "validation_macro_f1": float(score)})
        print(history[-1], flush=True)
        if best is None or score > best[0]:
            best = (score, epoch, {k: v.clone() for k, v in model.state_dict().items()})
    model.load_state_dict(best[2])
    probability = predict(splits["test"])
    held = predict(splits["validation"])
    if save:
        model.config.id2label = dict(enumerate(labels))
        model.config.label2id = {c: i for i, c in enumerate(labels)}
        model.save_pretrained(save)
        tokenizer.save_pretrained(save)
    return ([labels[i] for i in probability.argmax(-1).tolist()], probability.max(-1).values.tolist(),
            {"base_model": BASE_MODEL, "seed": seed, "epochs": epochs, "best_epoch": best[1],
             "batch_size": batch_size, "max_length": length, "history": history,
             "validation": [(labels[i], p) for i, p in zip(held.argmax(-1).tolist(),
                                                          held.max(-1).values.tolist(),
                                                          strict=True)]})


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("csv", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--models", nargs="+", required=True,
                        choices=["majority", "keywords", "tfidf", "distilbert"])
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--epochs", type=int, default=4)
    parser.add_argument("--save", type=Path, help="directory for the fine-tuned weights")
    args = parser.parse_args()
    splits, left_out = load(args.csv)
    args.out.mkdir(parents=True, exist_ok=True)
    texts = [t for _, t, _ in splits["test"]]
    for name in args.models:
        started, extra, confidence = time.time(), {}, None
        if name == "majority":
            picked, _ = majority(splits["train"], texts)
        elif name == "keywords":
            picked, _ = keywords(splits["train"], texts)
        elif name == "tfidf":
            picked, confidence, extra = tfidf(splits)
        else:
            picked, confidence, extra = distilbert(splits, args.seed, args.epochs, args.save)
        label = f"{name}-seed{args.seed}" if name == "distilbert" else name
        (args.out / f"cwe-{label}.json").write_text(json.dumps({
            "model": label, "source": URL, "sha256": SHA256, "left_out": left_out,
            "split_sizes": {k: len(v) for k, v in splits.items()},
            "seconds": round(time.time() - started), **extra,
            "validation_gold": [c for _, _, c in splits["validation"]],
            "test": [[cve, gold, guess, None if confidence is None else round(confidence[i], 4)]
                     for i, ((cve, _, gold), guess) in enumerate(
                         zip(splits["test"], picked, strict=True))]}), encoding="utf-8")
        hit = sum(g == p for (_, _, g), p in zip(splits["test"], picked, strict=True))
        print(f"{label}: test accuracy {hit / len(picked):.4f} on {len(picked)}", flush=True)


if __name__ == "__main__":
    main()
