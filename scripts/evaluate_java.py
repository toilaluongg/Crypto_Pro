"""Evaluate the Java analyzer on CryptoAPI-Bench and CamBench_Cap (labels made by their authors).

Neither benchmark is stored here. Clone them first, at the commits recorded in the evidence file:
  git clone https://github.com/CryptoGuardOSS/cryptoapi-bench
  git clone https://github.com/CROSSINGTUD/CamBench

Usage: python scripts/evaluate_java.py CRYPTOAPI_DIR [CAMBENCH_DIR] [--projects DIR] [--output FILE]
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import time
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

import yaml

from keynonce_guard.java.analyzer import VERSION, JavaAnalyzer
from keynonce_guard.metrics import compute_metrics, wilson_interval

# weakness class -> rules that answer it; None: outside the scope of a key/nonce tool
CAPI = {
    "PredictableCryptographicKey": {"KN001", "KN002"}, "PredictablePBEPassword": {"KN001"},
    "PredictableKeyStorePassword": {"KN001"}, "PredictableSeeds": {"KN002"},
    "UntrustedPRNG": {"KN002"}, "StaticSalts": {"KN033"}, "LessThan1000IterationPBE": {"KN033"},
    "EcbInSymmCrypto": {"KN013"}, "StaticInitializationVector": {"KN003"},
    "BrokenCrypto": {"KN031"}, "InsecureAsymmetricCipher": {"KN034"}, "BrokenHash": {"KN032"},
    "DummyHostNameVerifier": None, "DummyCertValidation": None, "ImproperSocketManualHost": None,
    "HttpProtocol": None,
}
CAMBENCH = {"brokencrypto": {"KN031"}, "brokenhash": {"KN032"}, "ecbmode": {"KN013"},
            "insecurerandom": {"KN002"}, "pbeparameters": {"KN033", "KN001"},
            "smallkeysize": {"KN034"}, "staticiv": {"KN003", "KN002"}}
_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


def sheet_rows(path: Path) -> list[dict[str, str]]:
    archive = zipfile.ZipFile(path)
    shared = ["".join(t.text or "" for t in s.iter(_NS + "t")) for s in ElementTree.fromstring(
        archive.read("xl/sharedStrings.xml")).findall(_NS + "si")]
    rows = []
    for row in ElementTree.fromstring(archive.read("xl/worksheets/sheet1.xml")).iter(_NS + "row"):
        cells = {}
        for cell in row:
            value = cell.find(_NS + "v")
            if value is not None:
                cells[cell.get("r").rstrip("0123456789")] = (
                    shared[int(value.text)] if cell.get("t") == "s" else value.text)
        rows.append(cells)
    return rows


def fired(paths: list[Path]) -> set[str]:
    files = [(p.name, p.read_text("utf-8", "replace")) for p in paths]
    return {f.rule_id for f in JavaAnalyzer().analyze(files, "S-bench", 2_000_000).findings}


def cryptoapi_cases(root: Path) -> list[dict[str, Any]]:
    files = {p.stem: p for p in root.rglob("*.java")}
    group, cases = "", []
    for row in sheet_rows(root / "CryptoAPI-Bench_details.xlsx")[1:]:
        group = row.get("A") or group
        if row.get("D") not in ("0", "1"):
            continue
        names = [n.strip().removesuffix(".java") for n in row["B"].split("\n") if n.strip()]
        kind = next((k for k in CAPI if names[0].startswith(k)), None)
        # the sheet writes ABPM for files that are named ABMC
        names = [n if n in files else n.replace("ABPM", "ABMC") for n in names]
        paths = [files[n] for n in names if n in files]
        cases.append({"id": "+".join(names), "group": group.strip(), "class": kind or "unmapped",
                      "rules": CAPI.get(kind), "misuse": row["D"] == "1", "paths": paths,
                      "missing": len(paths) != len(names)})
    return cases


def cambench_cases(root: Path) -> list[dict[str, Any]]:
    """Labels come from the authors' metadata, not from folder names: a "truepositive" folder also
    holds the corrected version of its case."""
    base = root / "CamBench_Cap" / "src" / "main"
    package = "java/org/cambench/cap/"
    misuse: set[str] = set()
    safe: set[str] = set()
    for meta in sorted(base.rglob("*.yaml")):
        data = yaml.safe_load(meta.read_text("utf-8"))
        usage = data["crypto-usage"]
        name = usage["location"]["file"].split(package)[-1]
        (misuse if usage["violation"] else safe).add(name)
        fixed = (data.get("fix") or {}).get("file")
        if fixed:
            safe.add(fixed.split(package)[-1])
    cases = []
    for path in sorted((base / package).rglob("*.java")):
        parts = path.relative_to(base / package).parts
        name = "/".join(parts)
        labelled = name in misuse or name in safe
        cases.append({"id": name, "group": parts[0], "class": parts[-2],
                      "rules": CAMBENCH[parts[-2]] if labelled else None,
                      "misuse": name in misuse, "paths": [path], "missing": not labelled})
    return cases


def score(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """One verdict per case: did a rule for the labelled weakness fire?"""
    metrics = compute_metrics([{"expected": ["misuse"] if c["misuse"] else [],
                                "observed": ["misuse"] if c["fired"] & (c["rules"] or set())
                                else []} for c in cases])
    count = metrics["case_level"]
    return {**{k: count[k] for k in ("tp", "fp", "fn", "tn")},
            **{k: metrics[k] for k in ("precision", "recall", "f1")}, "mcc": count["mcc"],
            "recall_ci95": wilson_interval(count["tp"], count["tp"] + count["fn"]),
            "false_alarm_rate_ci95": wilson_interval(count["fp"], count["fp"] + count["tn"])}


def head(folder: Path) -> str:
    return subprocess.run(["git", "-C", str(folder), "rev-parse", "HEAD"], capture_output=True,
                          text=True, check=True).stdout.strip()


def summarise(name: str, root: Path, cases: list[dict[str, Any]]) -> dict[str, Any]:
    for case in cases:
        case["fired"] = fired(case["paths"]) if case["paths"] else set()
    covered = [c for c in cases if c["rules"]]

    def by(key: str) -> dict[str, Any]:
        return {v: score([c for c in covered if c[key] == v])
                for v in dict.fromkeys(c[key] for c in covered)}
    return {"benchmark": name, "commit": head(root), "cases": len(cases),
            "in_scope": score(covered), "all_cases_including_out_of_scope": score(cases),
            "out_of_scope_cases": len(cases) - len(covered),
            "cases_with_missing_file_or_label": sum(c["missing"] for c in cases),
            "by_group": by("group"), "by_class": by("class"),
            "missed": [c["id"] for c in covered if c["misuse"] and not c["fired"] & c["rules"]],
            "false_alarms": [c["id"] for c in covered if not c["misuse"]
                             and c["fired"] & c["rules"]]}


# Version 0.1.0 was written with only the "Basis" group of CryptoAPI-Bench open, then frozen and run
# once on everything else. Its misses on CryptoAPI-Bench were read afterwards and three general
# gaps were closed (0.2.0). The source of CamBench cases has not been read by the developer.
FIRST_RUN = {
    "analyzer_version": "0.1.0",
    "cryptoapi_bench_all": {"tp": 105, "fp": 10, "fn": 20, "tn": 22},
    "cryptoapi_bench_held_out_groups": {"tp": 85, "fp": 10, "fn": 19, "tn": 11},
    "cambench_cap": {"tp": 200, "fp": 3, "fn": 13, "tn": 353},
}
LIMITATIONS = [
    ("54 of the 623 CamBench_Cap files have no label in the authors' metadata and are not scored."),
    ("Benchmarks are synthetic one-file or two-file cases; recall on real projects is unknown "
     "because the real projects scanned here have no labels."),
    ("The final CryptoAPI-Bench figure is a development result, not a held-out one."),
    ("Certificate, hostname and plain-HTTP cases are out of scope for a key/nonce tool and count "
     "as misses only in all_cases_including_out_of_scope."),
    ("java.util.Random is reported only when it reaches a key, IV, salt or seed, so "
     "UntrustedPRNGCase1 (prints a random number) is not reported by design."),
    ("Iteration counts are checked against the 1,000 minimum of SP 800-132; CamBench labels "
     "larger counts as misuse too."),
    ("Two CryptoAPI-Bench labels look wrong and are left as they are: "
     "PredictableCryptographicKeyABSCase1 (the constant is overwritten before use) and "
     "PredictableCryptographicKeyABHCase1 (the key comes from SecureRandom)."),
]


def scan_projects(root: Path) -> list[dict[str, Any]]:
    """Unlabelled real projects: how much is reported, and how long it takes."""
    out = []
    for folder in sorted(p for p in root.iterdir() if p.is_dir()):
        files = [(str(p.relative_to(folder)), p.read_text("utf-8", "replace"))
                 for p in sorted(folder.rglob("*.java")) if "/test/" not in p.as_posix()]
        started = time.perf_counter()
        result = JavaAnalyzer().analyze(files, "S-real", 10**8)
        rules = Counter(f.rule_id for f in result.findings)
        out.append({"project": folder.name, "commit": head(folder), "files": len(files),
                    "seconds": round(time.perf_counter() - started),
                    "findings": len(result.findings), "by_rule": dict(sorted(rules.items())),
                    "entry_points_without_calls": result.without_calls,
                    "incomplete": len(result.incomplete)})
        print(out[-1], flush=True)
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("cryptoapi", type=Path)
    parser.add_argument("cambench", type=Path, nargs="?")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--only", help="regular expression on the group name (development runs)")
    parser.add_argument("--projects", type=Path, help="folder of cloned real projects")
    args = parser.parse_args()
    cases = cryptoapi_cases(args.cryptoapi)
    if args.only:
        cases = [c for c in cases if re.search(args.only, c["group"])]
    report = {"analyzer_version": VERSION,
              "cryptoapi_bench": summarise("CryptoAPI-Bench", args.cryptoapi, cases)}
    if args.cambench:
        report["cambench_cap"] = summarise("CamBench_Cap", args.cambench,
                                           cambench_cases(args.cambench))
    if args.projects:
        report["real_projects"] = scan_projects(args.projects)
    report |= {"first_run_before_reading_misses": FIRST_RUN, "limitations": LIMITATIONS}
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for part in report.values():
        if isinstance(part, dict) and "in_scope" in part:
            brief = {k: {x: v[x] for x in ("tp", "fp", "fn", "tn")} for g in ("by_group", "by_class")
                     for k, v in part[g].items()}
            print(part["benchmark"], part["in_scope"], brief, "missed", part["missed"],
                  "false alarms", part["false_alarms"], sep="\n")


if __name__ == "__main__":
    main()
