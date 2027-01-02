"""What does the tool say when the evidence for a weakness has been taken away?

    python scripts/evaluate_observability.py --out docs/evidence/observability.json

Every labelled case of the capture and hunting corpora is scanned with all of its files, then again
with one source removed (the TLS key log, or baseline.yaml). For every weakness that the label says
is there, the verdict is counted: ``found``, ``blind`` ("cannot be checked") or ``not_seen``, which
is a false reassurance. Three ways of choosing between ``blind`` and ``not_seen`` are compared:

* ``silent``      what a scanner that only lists findings says: anything not found was not seen;
* ``input_type``  checkable when a file of a kind that the sign reads was handed in;
* ``content``     checkable when the parsed content holds what the sign needs (the tool).
"""

from __future__ import annotations

import argparse
import json
import tempfile
from collections import Counter
from dataclasses import replace
from pathlib import Path

from keynonce_guard import coverage
from keynonce_guard.bundle import BundleService
from keynonce_guard.config import Settings
from keynonce_guard.metrics import wilson_interval as wilson
from keynonce_guard.rules import RULES
from keynonce_guard.storage import EvidenceStore

ROOT = Path(__file__).resolve().parents[1]
POLICIES = ("silent", "input_type", "content")


def cases():
    """(case, split, [(name, path)], expected signs, name of the removable source)."""
    pcap = ROOT / "corpus" / "pcap"
    for c in json.loads((pcap / "manifest.json").read_text())["cases"]:
        files = [(f"{i}-{Path(f).name}", pcap / f) for i, f in enumerate(c["captures"])]
        logs = [(f"{i}-{Path(f).name}", pcap / f) for i, f in enumerate(c.get("keylogs", []))]
        yield c["case_id"], c["split"], files + logs, set(c["expected_rules"]), (
            "key_log", {name for name, _ in logs})
    hunt = ROOT / "corpus" / "hunt"
    for c in json.loads((hunt / "manifest.json").read_text())["cases"]:
        folder = hunt / "cases" / c["case_id"]
        files = [(p.name, p) for p in sorted(folder.iterdir())]
        yield c["case_id"], "hunt", files, set(c["expected_rules"]), (
            "baseline", {name for name, _ in files if name.startswith("baseline")})


def verdicts(result, kinds: set[str]) -> dict[str, dict[str, str]]:
    out = {policy: {} for policy in POLICIES}
    for row in result.rules:
        for sign in row["signs"]:
            rule, verdict = sign["rule_id"], sign["verdict"]
            found = verdict == coverage.FOUND
            out["content"][rule] = verdict
            out["silent"][rule] = coverage.FOUND if found else coverage.NOT_SEEN
            readable = kinds & set(RULES[rule].inputs)
            out["input_type"][rule] = (coverage.FOUND if found else
                                       coverage.NOT_SEEN if readable else coverage.BLIND)
    return out


def run(files, tmp: Path):
    settings = replace(Settings.from_env(), db_path=tmp / "db.sqlite", ai_enabled=False,
                       offline=True)
    items = [(name, path.read_bytes()) for name, path in files]
    result = BundleService(settings, EvidenceStore(settings.db_path)).scan_files(items)
    return verdicts(result, set(result.parts))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    rows, unreadable = [], []
    for case_id, split, files, expected, (source, names) in cases():
        conditions = {"all": files}
        if names:
            conditions[f"without_{source}"] = [f for f in files if f[0] not in names]
        for condition, subset in conditions.items():
            with tempfile.TemporaryDirectory() as tmp:
                try:
                    said = run(subset, Path(tmp))
                except Exception as exc:  # a case that cannot be read is listed, not dropped
                    unreadable.append(f"{case_id}/{condition}: {type(exc).__name__}")
                    continue
            rows.append({"case": case_id, "split": split, "condition": condition,
                         "removable": source if names else None, "expected": sorted(expected),
                         "verdicts": said})

    def count(pick):
        table = {}
        for policy in POLICIES:
            present, absent = Counter(), Counter()
            for row in pick:
                for rule, verdict in row["verdicts"][policy].items():
                    (present if rule in row["expected"] else absent)[verdict] += 1
            n = sum(present.values())
            table[policy] = {
                "weaknesses_present": n, **{f"present_{k}": v for k, v in sorted(present.items())},
                "false_reassurance": present[coverage.NOT_SEEN] / n if n else None,
                "false_reassurance_ci95": wilson(present[coverage.NOT_SEEN], n) if n else None,
                **{f"absent_{k}": v for k, v in sorted(absent.items())}}
        return table

    summary = {}
    for source in ("key_log", "baseline"):
        paired = [r for r in rows if r["removable"] == source]
        for condition in ("all", f"without_{source}"):
            summary[f"{source}:{condition}"] = count(
                [r for r in paired if r["condition"] == condition])
    summary["every_case:all"] = count([r for r in rows if r["condition"] == "all"])
    for split in sorted({r["split"] for r in rows}):
        summary[f"split:{split}:all_conditions"] = count([r for r in rows if r["split"] == split])
    args.out.write_text(json.dumps({"summary": summary, "unreadable": unreadable, "cases": rows},
                                   indent=1), encoding="utf-8")
    for name, table in summary.items():
        line = " | ".join(
            f"{p}: có lỗi {t['weaknesses_present']}, thấy {t.get('present_found', 0)}, mù "
            f"{t.get('present_blind', 0)}, trấn an sai {t.get('present_not_seen', 0)}"
            for p, t in table.items())
        print(f"{name}\n   {line}")
    print("không đọc được:", unreadable)


if __name__ == "__main__":
    main()
