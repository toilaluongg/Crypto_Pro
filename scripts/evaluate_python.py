"""Evaluate the Python analyzer on two benchmarks labelled by other people.

PyCryptoBench (Cryptolation authors, 1,836 files; copy and per-file results of other tools from the
CryptoEagle artifact) and CryptoBench (54 snippets). Neither is stored here; clone them first:
  git clone https://github.com/suzhiyang99/CryptoEagle
  git clone https://github.com/sunny-chokshi/cryptobench

Usage: python scripts/evaluate_python.py CRYPTOEAGLE_DIR CRYPTOBENCH_DIR [--output FILE]
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from evaluate_java import head, score

from keynonce_guard.analyzer import CryptoAnalyzer

# Benchmark rule number -> rules that answer it. The numbers have no published names in the
# artifact; the groups follow the libraries the metadata lists for each number. Numbers that are
# absent (1-4 and 13-18) use only requests, ssl, urllib, ldap, xml, yaml, pickle or re.
PYCRYPTO = {0: {"KN002"}, 5: {"KN002"}, 6: {"KN033"}, 7: {"KN031", "KN013", "KN003"},
            8: {"KN033", "KN032"}, 9: {"KN001", "KN031", "KN013", "KN003"}, 10: {"KN034"}, 11: {"KN032"},
            12: {"KN035", "KN001"}}
CRYPTOBENCH = {"321": {"KN001"}, "326": {"KN034"}, "327": {"KN031", "KN013"}, "328": {"KN032"},
               "329": {"KN003"}, "338": {"KN002"}, "759": {"KN033"}, "916": {"KN033"}}
OTHER_TOOLS = ("Bandit", "Dlint", "Semgrep", "Cryptolation", "CryptoEagle")


def fired(text: str) -> set[str]:
    try:
        return {f.rule_id for f in CryptoAnalyzer().analyze(text, "case.py", "S-bench")}
    except SyntaxError:
        return set()


def pycrypto(root: Path) -> dict[str, Any]:
    base = root / "benchmarks" / "PyCryptoBench"
    table = root / "experiments" / "python-baselines" / "tables" / "files.csv"
    others = {r["file"]: r for r in csv.DictReader(table.open(encoding="utf-8-sig"))}
    cases, skipped = [], 0
    for line in (base / "metadata.jsonl").read_text("utf-8").splitlines():
        row = json.loads(line)
        number = int(row["Rule"])
        if number not in PYCRYPTO:
            skipped += 1
            continue
        text = (base / row["source_path"]).read_text("utf-8")
        name = Path(row["source_path"]).name
        style = next((k for k in ("FieldSensitive", "Global", "DBLInterprocedural",
                                  "InterProcedural", "PathSensitive") if int(row[k])), "Direct")
        cases.append({"id": row["source_path"], "group": style, "class": number,
                      "rules": PYCRYPTO[number], "misuse": bool(int(row["HasVuln"])),
                      "fired": fired(text),
                      "others": {t: int(others[name][t]) > 0 for t in OTHER_TOOLS}})
    flawed = [c for c in cases if c["misuse"]]
    tools = {t: score([{**c, "fired": c["rules"] if c["others"][t] else set()} for c in cases])
             for t in OTHER_TOOLS}
    return {"commit": head(root), "files_in_scope": len(cases), "files_out_of_scope": skipped,
            "keynonce_guard": score(cases), "published_results_same_files": tools,
            "by_style": {g: score([c for c in cases if c["group"] == g])
                         for g in sorted({c["group"] for c in cases})},
            "by_benchmark_rule": {str(n): score([c for c in cases if c["class"] == n])
                                  for n in sorted(PYCRYPTO)},
            "missed": sorted(c["id"] for c in flawed if not c["fired"] & c["rules"]),
            "false_alarms": sorted(c["id"] for c in cases if not c["misuse"]
                                   and c["fired"] & c["rules"])}


def cryptobench(root: Path) -> dict[str, Any]:
    rows = [json.loads(line) for line in
            (root / "data" / "snippets.jsonl").read_text("utf-8").splitlines()]
    cases = []
    for row in rows:
        numbers = [n for n in CRYPTOBENCH if n in str(row["cwe"])]
        code = row.get("code") or row.get("snippet")
        cases.append({"id": row.get("sample_id") or row.get("id"), "class": str(row["cwe"]),
                      "rules": set().union(*(CRYPTOBENCH[n] for n in numbers)),
                      "misuse": row["label"] == "vuln", "fired": fired(code)})
    covered = [c for c in cases if c["rules"]]
    models: dict[str, list[tuple[bool, bool]]] = defaultdict(list)
    ids = {c["id"] for c in covered}
    with (root / "results" / "crypto_results.csv").open(encoding="utf-8-sig") as handle:
        for trial in csv.DictReader(handle):
            if trial["sample_id"] in ids:
                models[trial["model"]].append((trial["label"] == "vuln", trial["detected"] == "1"))

    def rate(rows: list[tuple[bool, bool]], label: bool) -> float:
        hits = [d for lab, d in rows if lab is label]
        return round(sum(hits) / len(hits), 4)
    return {"commit": head(root), "snippets_in_scope": len(covered),
            "snippets_out_of_scope": len(cases) - len(covered), "keynonce_guard": score(covered),
            "published_llm_results_same_snippets": {
                m: {"detection_rate": rate(r, True), "false_alarm_rate": rate(r, False)}
                for m, r in sorted(models.items())},
            "by_class": {k: score([c for c in covered if c["class"] == k])
                         for k in sorted({c["class"] for c in covered})},
            "missed": [c["id"] for c in covered if c["misuse"] and not c["fired"] & c["rules"]],
            "false_alarms": [c["id"] for c in covered if not c["misuse"]
                             and c["fired"] & c["rules"]]}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("cryptoeagle", type=Path)
    parser.add_argument("cryptobench", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    digest = hashlib.sha256(b"".join((ROOT / "src" / "keynonce_guard" / n).read_bytes()
                                     for n in ("analyzer.py", "py_policy.py"))).hexdigest()
    report = {"analyzer_version": CryptoAnalyzer.version, "analyzer_sha256": digest,
              "pycryptobench": pycrypto(args.cryptoeagle),
              "cryptobench": cryptobench(args.cryptobench)}
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for part in ("pycryptobench", "cryptobench"):
        for key, value in report[part].items():
            print(part, key, json.dumps(value)[:1500])


if __name__ == "__main__":
    main()
