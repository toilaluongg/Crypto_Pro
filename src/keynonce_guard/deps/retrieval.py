"""CVE/advisory retrieval (E4), knowledge staleness (E5) and CWE assignment over time (E3/E5).

Retrieval only proposes candidates. An advisory is linked to a component solely by the version
range check in `vulndb.assess`; no score computed here can assert a CVE.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import math
import random
import re
from collections import Counter, defaultdict
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from ..metrics import BOOTSTRAP_SEED, bootstrap_ci, wilson_interval
from .inventory import Component
from .vulndb import VulnStore, assess

_WORD = re.compile(r"[a-z0-9]+(?:[.-][a-z0-9]+)*")


def tokens(text: str) -> list[str]:
    out = []
    for word in _WORD.findall(text.lower()):
        out.append(word)
        if "-" in word or "." in word:
            out.extend(p for p in re.split(r"[.-]", word) if p)
    return out


class BM25:
    """Okapi BM25 (k1 = 1.5, b = 0.75); ties are broken by document ID, so runs are repeatable."""

    def __init__(self, docs: dict[str, str], k1: float = 1.5, b: float = 0.75) -> None:
        self.k1, self.b = k1, b
        self.length: dict[str, int] = {}
        self.postings: dict[str, list[tuple[str, int]]] = defaultdict(list)
        for doc_id, text in sorted(docs.items()):
            words = tokens(text)
            self.length[doc_id] = len(words)
            for word, n in Counter(words).items():
                self.postings[word].append((doc_id, n))
        self.average = sum(self.length.values()) / max(len(self.length), 1) or 1.0

    def search(self, query: str, limit: int = 10) -> list[tuple[str, float]]:
        scores: dict[str, float] = defaultdict(float)
        for word in sorted(set(tokens(query))):
            hits = self.postings.get(word, [])
            idf = math.log(1 + (len(self.length) - len(hits) + 0.5) / (len(hits) + 0.5))
            for doc_id, n in hits:
                norm = self.k1 * (1 - self.b + self.b * self.length[doc_id] / self.average)
                scores[doc_id] += idf * n * (self.k1 + 1) / (n + norm)
        return sorted(scores.items(), key=lambda x: (-x[1], x[0]))[:limit]


# ------------------------------------------------------------------ E4: ranking quality
def ranking_metrics(ranked: list[str], relevant: set[str], k: int = 10) -> dict[str, float]:
    gain = sum(1 / math.log2(i + 2) for i, d in enumerate(ranked[:k]) if d in relevant)
    ideal = sum(1 / math.log2(i + 2) for i in range(min(k, len(relevant))))
    first = next((i for i, d in enumerate(ranked) if d in relevant), None)
    return {
        "recall_at_1": len(set(ranked[:1]) & relevant) / len(relevant),
        "recall_at_5": len(set(ranked[:5]) & relevant) / len(relevant),
        "recall_at_10": len(set(ranked[:10]) & relevant) / len(relevant),
        "mrr": 1 / (first + 1) if first is not None else 0.0,
        "ndcg_at_10": gain / ideal,
        "false_linkage_at_10": (sum(d not in relevant for d in ranked[:k]) / len(ranked[:k])
                                if ranked else 0.0),
    }


def evaluate_retrieval(corpus: Path) -> dict[str, Any]:
    manifest = json.loads((corpus / "manifest.json").read_text(encoding="utf-8"))
    store = VulnStore(corpus / "vulndb", offline=True)
    records = {v: store.record(v) for p in manifest["packages"] for v in p["advisories"]}
    records = {v: r for v, r in records.items() if r}
    text = {v: f"{r['record'].get('summary') or ''} {r['record'].get('details') or ''}"
            for v, r in records.items()}
    published = {v: (r["record"].get("published") or "")[:10] for v, r in records.items()}
    index = BM25(text)
    newest = sorted(records, key=lambda v: (published[v], v), reverse=True)
    rows: dict[str, list[dict[str, float]]] = defaultdict(list)
    without_answer = 0
    pairs: list[str] = []
    for package in manifest["packages"]:
        for version, truth in package["osv_affected_by_version"].items():
            relevant = set(truth) & set(records)
            component = Component(package["ecosystem"], package["name"], version, "manifest.json")
            found = {v: assess(component, records[v], {}) for v in newest}
            ranked = {
                "text_only_bm25": [d for d, _ in index.search(f"{package['name']} {version}",
                                                              len(records))],
                "component_name": [v for v in newest if found[v]],
                "component_and_version": [v for v in newest
                                          if found[v] and found[v].match == "applicable"],
            }
            if not relevant:
                without_answer += 1
                for name, items in ranked.items():
                    rows[f"{name}:clean"].append({"proposed": float(bool(items))})
                continue
            pairs.extend(published[v] for v in relevant)
            for name, items in ranked.items():
                rows[name].append(ranking_metrics(items, relevant))
    names = ("text_only_bm25", "component_name", "component_and_version")

    def summary(name: str) -> dict[str, Any]:
        data = rows[name]
        out = {k: round(sum(r[k] for r in data) / len(data), 4) for k in data[0]}
        out["ci95"] = {k: bootstrap_ci(data, lambda s, k=k: sum(r[k] for r in s) / len(s))
                       for k in ("recall_at_10", "mrr", "ndcg_at_10")}
        clean = rows[f"{name}:clean"]
        out["queries_without_answer_that_got_a_proposal"] = (
            f"{int(sum(r['proposed'] for r in clean))}/{len(clean)}")
        return out

    taken = date.fromisoformat(manifest["retrieved_at"][:10])
    staleness = []
    for days in (90, 180, 365, 730):
        cut = (taken - timedelta(days=days)).isoformat()
        missed = sum(p > cut for p in pairs)
        staleness.append({"snapshot_age_days": days, "missed": missed, "applicable_pairs":
                          len(pairs), "missed_share": round(missed / len(pairs), 4)})
    return {
        "documents": len(records), "queries": len(rows[names[0]]),
        "queries_without_answer": without_answer,
        "relevance": "OSV service answer for the exact version (independent of the local engine)",
        "systems": {n: summary(n) for n in names},
        "snapshot_staleness": staleness,
    }


# ------------------------------------------------------------------ E3/E5: CWE from text
TARGETS = ("CWE-321", "CWE-323", "CWE-326", "CWE-327", "CWE-328", "CWE-329", "CWE-330", "CWE-331",
           "CWE-338", "CWE-340")
# Written without reading NVD records; first match wins (most specific first).
KEYWORDS: tuple[tuple[str, str], ...] = (
    ("CWE-323", r"nonce re-?use|re-?us\w+ (?:of )?(?:a |the )?(?:nonce|iv)\b"),
    ("CWE-329", r"(?:static|fixed|predictable|hard-?coded|zero|constant) (?:iv\b|initiali[sz]ation)"),
    ("CWE-321", r"hard-?coded|embedded key|same (?:private |encryption )?key"),
    ("CWE-338", (r"weak (?:prng|random)|pseudo-?random|math\.random|\brand\(\)|mt_rand|"
                r"insecure random|non-?cryptographic")),
    ("CWE-331", r"insufficient entropy|low entropy|not enough entropy|lack of entropy"),
    ("CWE-340", r"predictable (?:id|identifier|token|session)"),
    ("CWE-328", r"\bmd5\b|\bsha-?1\b|weak hash|unsalted"),
    ("CWE-326", (r"weak encryption|key (?:size|length)|(?:512|1024)-bit|inadequate encryption|"
                r"insufficient(?:ly)? (?:strong|encryption)")),
    ("CWE-330", r"predictable|insufficiently random"),
)
_KEYWORDS = tuple((cwe, re.compile(p, re.IGNORECASE)) for cwe, p in KEYWORDS)


def keyword_cwe(text: str) -> str:
    return next((cwe for cwe, pattern in _KEYWORDS if pattern.search(text)), "CWE-327")


def neighbour_cwe(index: BM25, labels: dict[str, list[str]], text: str, k: int = 15) -> str:
    votes: Counter[str] = Counter()
    for doc_id, score in index.search(text, k):
        for cwe in labels[doc_id]:
            votes[cwe] += score / len(labels[doc_id])
    return min(votes, key=lambda c: (-votes[c], c)) if votes else "CWE-327"


def _score(rows: list[tuple[set[str], str]], ci: bool = True) -> dict[str, Any]:
    hits = sum(p in y for y, p in rows)
    f1 = []
    for cwe in TARGETS:
        support = sum(cwe in y for y, _ in rows)
        if support < 5:
            continue
        tp = sum(cwe in y and p == cwe for y, p in rows)
        predicted = sum(p == cwe for _, p in rows)
        f1.append(2 * tp / (support + predicted))
    out = {"cases": len(rows), "exact_cwe_accuracy": round(hits / len(rows), 4),
           "macro_f1_classes_with_5_cases": round(sum(f1) / len(f1), 4), "classes_scored": len(f1),
           "cwe_330_predicted_when_not_labelled":
               sum(p == "CWE-330" and p not in y for y, p in rows)}
    if ci:
        out["accuracy_ci95"] = wilson_interval(hits, len(rows))
    return out


def load_nvd(corpus: Path) -> list[dict[str, Any]]:
    data = gzip.decompress((corpus / "nvd-crypto.jsonl.gz").read_bytes())
    manifest = json.loads((corpus / "manifest.json").read_text(encoding="utf-8"))
    if hashlib.sha256(data).hexdigest() != manifest["sha256_uncompressed"]:
        raise ValueError("NVD subset does not match its pinned digest")
    return [json.loads(line) for line in data.decode("utf-8").splitlines()]


def evaluate_cwe_over_time(corpus: Path, repeats: int = 20) -> dict[str, Any]:
    """Newest fifth as the temporal test, against random splits of the same size.

    Only records NVD returned for a CWE filter are scored. Records found by a phrase query contain
    the very words a text rule looks for, so scoring them would reward the selection.
    """
    labelled = [{**r, "cwes": sorted(set(r["cwes"]) & set(TARGETS))} for r in load_nvd(corpus)]
    labelled = [r for r in labelled if r["cwes"]]
    rows = sorted((r for r in labelled if "cwe" in r["selected_by"]),
                  key=lambda r: (r["published"], r["id"]))
    cut = rows[-(len(rows) // 5)]["published"]

    def run(train: list[dict], test: list[dict], ci: bool = True) -> dict[str, Any]:
        labels = {r["id"]: r["cwes"] for r in train}
        index = BM25({r["id"]: r["description"] for r in train})
        common = Counter(c for r in train for c in r["cwes"]).most_common(1)[0][0]
        products = {p for r in train for p in r["products"]}
        return {
            "train": len(train), "test": len(test),
            "test_share_with_a_product_seen_in_train": round(
                sum(bool(set(r["products"]) & products) for r in test) / len(test), 4),
            "most_common_class": _score([(set(r["cwes"]), common) for r in test], ci),
            "keyword_rules": _score([(set(r["cwes"]), keyword_cwe(r["description"]))
                                     for r in test], ci),
            "bm25_nearest_neighbours": _score(
                [(set(r["cwes"]), neighbour_cwe(index, labels, r["description"]))
                 for r in test], ci)}

    temporal = run([r for r in rows if r["published"] < cut],
                   [r for r in rows if r["published"] >= cut])
    rng = random.Random(BOOTSTRAP_SEED)
    accuracy: dict[str, list[float]] = defaultdict(list)
    macro: dict[str, list[float]] = defaultdict(list)
    for _ in range(repeats):
        order = rows[:]
        rng.shuffle(order)
        result = run(order[temporal["test"]:], order[:temporal["test"]], ci=False)
        for name in ("most_common_class", "keyword_rules", "bm25_nearest_neighbours"):
            accuracy[name].append(result[name]["exact_cwe_accuracy"])
            macro[name].append(result[name]["macro_f1_classes_with_5_cases"])
    return {
        "records": len(rows), "excluded_phrase_selected": len(labelled) - len(rows), "classes": list(TARGETS), "cut": cut,
        "labels": "CWE in the NVD record (analyst or CNA); not relabelled",
        "temporal_split": temporal,
        "random_split": {"repeats": repeats, "test": temporal["test"], **{
            name: {"exact_cwe_accuracy_mean": round(sum(v) / len(v), 4),
                   "exact_cwe_accuracy_range": [min(v), max(v)],
                   "macro_f1_mean": round(sum(macro[name]) / len(v), 4)}
            for name, v in accuracy.items()}},
    }


def evaluate(deps: Path, nvd: Path) -> dict[str, Any]:
    return {
        "experiment": "E4 retrieval, E5 temporal holdout, E3 CWE assignment from text",
        "retrieval": evaluate_retrieval(deps),
        "cwe_over_time": evaluate_cwe_over_time(nvd),
        "limitations": [
            ("The retrieval corpus covers 19 packages chosen by the project, mostly crypto "
             "libraries; the text query is the package name and version only."),
            ("Staleness counts advisories by publication date for the versions in the corpus; it "
             "is not a forecast for other packages."),
            ("NVD labels are noisy: the same weakness is filed under CWE-326, CWE-327 or CWE-310 "
             "by different analysts, which bounds the reachable accuracy."),
            ("A first run cut at 2025-01-01 and scored phrase-selected records too; 222 of its 257 "
             "test records came from phrase queries and keyword rules scored 0.89. That figure "
             "reflected the selection and was discarded. NVD returns few records by CWE after "
             "2024, so the split is now the newest fifth of the CWE-selected records."),
            ("CWE assignment from text is an experiment. Findings take their CWE from the rule "
             "that fired, never from this classifier."),
            ("The CVE List V5 bulk snapshot could not be downloaded in this environment; the NVD "
             "API 2.0 was used instead."),
        ],
    }
