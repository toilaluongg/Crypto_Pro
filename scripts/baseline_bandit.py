"""Experiment E2 baseline: compare KeyNonce Guard with Bandit (PyCQA) on the same labels.

Bandit is an independent, widely used Python security linter. It parses the AST and never runs the
scanned code, like KeyNonce Guard. Only Bandit tests with a key/nonce/RNG meaning are mapped (table
MAPPING below); other Bandit tests are outside the topic and are ignored, so they count neither for
nor against it.

Usage:
  python -I scripts/baseline_bandit.py OUT.json [--benchmark DIR]

  --benchmark DIR  folder of unmodified third-party projects (one sub-folder each, as used by
                   scripts/repo_benchmark_scan.py). Every mapped Bandit hit there is counted as a
                   false alarm for the key/nonce task, because the KeyNonce Guard review of the same
                   projects found no key/nonce flaw (docs/evidence/repo-benchmark.json).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from keynonce_guard.metrics import compute_metrics, confusion_ci

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus" / "source"

# Bandit test -> topic class. Classes group the KeyNonce Guard rules with the same meaning.
MAPPING = {
    "B105": "static_key",    # hardcoded_password_string
    "B106": "static_key",    # hardcoded_password_funcarg
    "B107": "static_key",    # hardcoded_password_default
    "B311": "weak_random",   # random module (non-CSPRNG)
}
RULE_CLASS = {"KN001": "static_key", "KN002": "weak_random", "KN007": "weak_random",
              "KN003": "nonce_misuse", "KN008": "nonce_misuse", "KN005": "aead_unverified",
              "KN006": "key_lifecycle"}
NO_BANDIT_EQUIVALENT = sorted({c for c in RULE_CLASS.values()} - set(MAPPING.values()))


def run_bandit(path: Path) -> list[dict]:
    proc = subprocess.run(
        [sys.executable, "-m", "bandit", "-q", "-f", "json", "-r", str(path)],
        capture_output=True, text=True, check=False)
    return json.loads(proc.stdout or "{}").get("results", [])


def bandit_version() -> str:
    proc = subprocess.run([sys.executable, "-m", "bandit", "--version"],
                          capture_output=True, text=True, check=False)
    return proc.stdout.splitlines()[0].strip() if proc.stdout else "unknown"


def corpus_comparison() -> dict:
    manifest = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))
    ours = {c["case_id"]: c for c in json.loads(
        (ROOT / "docs" / "evidence" / "corpus-evaluation.json").read_text("utf-8"))["cases"]}
    hits: dict[str, set[str]] = {}
    for item in run_bandit(CORPUS):
        rel = Path(item["filename"]).resolve().relative_to(CORPUS).as_posix()
        if item["test_id"] in MAPPING:
            hits.setdefault(rel, set()).add(MAPPING[item["test_id"]])
    rows = {"bandit": [], "keynonce_guard": []}
    for case in manifest["cases"]:
        expected = {RULE_CLASS[r] for r in case["expected_rules"]}
        rows["bandit"].append({"expected": expected, "observed": hits.get(case["path"], set())})
        observed = {RULE_CLASS.get(r, r) for r in ours[case["case_id"]]["observed"]}
        rows["keynonce_guard"].append({"expected": expected, "observed": observed})
    out = {}
    for tool, data in rows.items():
        m = compute_metrics(data)
        in_scope = [{"expected": r["expected"] & set(MAPPING.values()),
                     "observed": r["observed"] & set(MAPPING.values())} for r in data]
        out[tool] = {"all_classes": {k: m[k] for k in ("tp", "fp", "fn", "tn", "precision",
                                                       "recall", "f1", "macro_f1")}
                     | {"case_mcc": m["case_level"]["mcc"], "ci95": m["ci95"],
                        "per_class": m["per_rule"]},
                     "classes_bandit_can_express": {
                         k: v for k, v in compute_metrics(in_scope).items()
                         if k in ("tp", "fp", "fn", "tn", "precision", "recall", "f1")}}
    return {"cases": len(manifest["cases"]), **out}


def benchmark_false_alarms(folder: Path) -> dict:
    projects = {}
    total = Counter()
    for project in sorted(p for p in folder.iterdir() if p.is_dir()):
        counts = Counter(MAPPING[r["test_id"]] for r in run_bandit(project)
                         if r["test_id"] in MAPPING)
        files = sum(1 for p in project.rglob("*.py") if "__pycache__" not in p.parts)
        projects[project.name] = {"files": files, "mapped_hits": dict(counts)}
        total.update(counts)
    files = sum(p["files"] for p in projects.values())
    hits = sum(total.values())
    return {"files": files, "bandit_mapped_hits": hits, "by_class": dict(total),
            "keynonce_guard_findings": 0, "projects": projects,
            "keynonce_guard_source": "docs/evidence/repo-benchmark.json",
            "bandit_alarm_ci95_per_file": confusion_ci(0, hits, 0, max(files - hits, 0))[
                "specificity"] if files else None}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--benchmark", type=Path)
    args = parser.parse_args()
    report = {
        "experiment": "E2 baseline — rule-based linter (Bandit) vs KeyNonce Guard",
        "measured_on": datetime.now(UTC).date().isoformat(),
        "bandit_version": bandit_version(),
        "mapping": MAPPING,
        "rule_classes": RULE_CLASS,
        "classes_without_bandit_check": NO_BANDIT_EQUIVALENT,
        "corpus": corpus_comparison(),
        "fairness_notes": [
            ("corpus/source is project-owned and was written alongside KeyNonce Guard; it favours "
            "the tool. The third-party benchmark is the less biased comparison."),
            ("Bandit flags any `random` use or password-like string, not only those reaching a "
            "key/nonce; that is by design for a general linter, but it is what an analyst would "
            "triage, so every mapped hit is counted."),
            ("Third-party hits were not reviewed one by one; they are counted as false alarms because "
            "the KeyNonce Guard review of the same projects found no key/nonce flaw, which is "
            "itself unblinded."),
            ("OOD by weakness family is not reported for the rule engines: neither tool is trained, "
            "so a family holdout does not change their output; it is measured for the ML arm (E1)."),
            "LLM-only and hybrid arms: docs/evidence/llm-evaluation.json.",
            ("KeyNonce Guard figures here are from analyzer 0.1.0. Analyzer 0.2.0 still raises 0 "
             "findings for the key, nonce and RNG classes compared here; its new algorithm rules "
             "raise 22 (docs/evidence/repo-benchmark.json)."),
        ],
    }
    if args.benchmark:
        report["third_party_benchmark"] = benchmark_false_alarms(args.benchmark)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                           encoding="utf-8")
    print(json.dumps({k: v for k, v in report["corpus"].items() if k != "cases"}, indent=1)[:1500])


if __name__ == "__main__":
    main()
