"""Score the tool on the testbed captures, as registered in lab/testbed/scenarios.json.

    python scripts/evaluate_testbed.py corpus/testbed --out docs/evidence/testbed.json

The truth of a scenario is what its configuration violates. Each capture condition is scanned on
its own; for every required sign the verdict is counted, and every sign reported that the
configuration does not explain is a false alarm.

With ``--loss lab/testbed/heldout-loss.json`` the whole captures are scanned again with packets
dropped at random, the test that was registered after the completeness rule was written.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import struct
import tempfile
from collections import Counter
from dataclasses import replace
from pathlib import Path

from keynonce_guard.bundle import BundleRejected, BundleService
from keynonce_guard.config import Settings
from keynonce_guard.metrics import wilson_interval
from keynonce_guard.storage import EvidenceStore

ROOT = Path(__file__).resolve().parents[1]
CONDITIONS = ("full", "no_keylog", "snaplen96", "client_only", "server_only", "late_start")


def source_digest() -> str:
    digest = hashlib.sha256()
    for path in sorted((ROOT / "src").rglob("*")):
        if path.is_file() and path.suffix in (".py", ".json", ".txt"):
            digest.update(path.relative_to(ROOT).as_posix().encode() + b"\0" + path.read_bytes())
    return digest.hexdigest()


def lose(pcap: bytes, rate: float, seed: str) -> bytes:
    """A classic little-endian pcap with each record dropped with probability `rate`."""
    chance, out, pos = random.Random(seed), [pcap[:24]], 24
    while pos + 16 <= len(pcap):
        end = pos + 16 + struct.unpack_from("<I", pcap, pos + 8)[0]
        if chance.random() >= rate:
            out.append(pcap[pos:end])
        pos = end
    return b"".join(out)


def loss_test(captures: Path, scenarios: list[dict], plan: dict) -> dict:
    out = {}
    for rate in plan["rates"]:
        required: Counter = Counter()
        false_alarms, missed = 0, []
        for spec in scenarios:
            folder = captures / spec["id"]
            keylog = folder / "sslkeylog.txt"
            for seed in plan["seeds"]:
                with tempfile.TemporaryDirectory() as tmp:
                    pcap = Path(tmp) / "lossy.pcap"
                    pcap.write_bytes(lose((folder / "full.pcap").read_bytes(), rate,
                                          f"{spec['id']}/{rate}/{seed}"))
                    said = scan([pcap] + ([keylog] if keylog.exists() else []))["verdicts"]
                for sign in spec["required"]:
                    verdict = said.get(sign, "refused")
                    required[verdict] += 1
                    if verdict == "not_seen":
                        missed.append(f"{spec['id']} seed {seed}: {sign}")
                expected = set(spec["required"]) | set(spec["acceptable"])
                false_alarms += sum(v == "found" and r not in expected for r, v in said.items())
        n = sum(required.values())
        out[str(rate)] = {"weaknesses": n, **dict(required), "false_alarms": false_alarms,
                          "false_reassurance_ci95": wilson_interval(required["not_seen"], n),
                          "not_seen_cases": missed}
    return out


def scan(files: list[Path]) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        settings = replace(Settings.from_env(), db_path=Path(tmp) / "db.sqlite",
                           ai_enabled=False, offline=True)
        service = BundleService(settings, EvidenceStore(settings.db_path))
        try:
            result = service.scan_uploads([(p.name, p.read_bytes()) for p in files])
        except BundleRejected as exc:
            return {"refused": str(exc), "verdicts": {}, "decision": None}
    signs = {s["rule_id"]: s["verdict"] for row in result.rules for s in row["signs"]}
    failed = {kind: part["error"] for kind, part in result.parts.items() if "error" in part}
    return {"verdicts": signs, "decision": result.gate["decision"], "errors": failed}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("captures", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--loss", type=Path)
    args = parser.parse_args()
    registered = json.loads((ROOT / "lab" / "testbed" / "scenarios.json").read_text("utf-8"))
    if args.loss:
        plan = json.loads(args.loss.read_text("utf-8"))
        result = loss_test(args.captures, registered["scenarios"], plan)
        args.out.write_text(json.dumps({"source_sha256": source_digest(), "rates": result},
                                       indent=1) + "\n", encoding="utf-8")
        print(json.dumps(result, indent=1))
        return
    rows = []
    for spec in registered["scenarios"]:
        folder = args.captures / spec["id"]
        keylog = folder / "sslkeylog.txt"
        for condition in CONDITIONS:
            if condition == "no_keylog" and not keylog.exists():
                continue  # SSH has no key log to take away
            pcap = folder / ("full.pcap" if condition == "no_keylog" else f"{condition}.pcap")
            files = [pcap] + ([keylog] if keylog.exists() and condition != "no_keylog" else [])
            out = scan(files)
            expected = set(spec["required"]) | set(spec["acceptable"])
            rows.append({
                "scenario": spec["id"], "kind": spec["kind"], "condition": condition,
                "required": {r: out["verdicts"].get(r, "refused") for r in spec["required"]},
                "false_alarms": sorted(r for r, v in out["verdicts"].items()
                                       if v == "found" and r not in expected),
                "answers": dict(Counter(out["verdicts"].values())),
                **{k: out[k] for k in ("decision", "errors", "refused") if out.get(k)}})
    summary = {}
    for condition in CONDITIONS:
        here = [r for r in rows if r["condition"] == condition]
        required = Counter(v for r in here for v in r["required"].values())
        answers = Counter()
        for row in here:
            answers.update(row["answers"])
        n = sum(required.values())
        summary[condition] = {
            "scenarios": len(here), "weaknesses": n, **{k: required.get(k, 0) for k in
                                                       ("found", "partly", "blind", "not_seen")},
            "false_reassurance": required["not_seen"] / n,
            "false_reassurance_ci95": wilson_interval(required["not_seen"], n),
            "false_alarms": sum(len(r["false_alarms"]) for r in here),
            "definite_negative_share": answers["not_seen"] / sum(answers.values())}
    args.out.write_text(json.dumps({"source_sha256": source_digest(), "summary": summary,
                                    "rows": rows}, indent=1) + "\n", encoding="utf-8")
    for condition, s in summary.items():
        print(f"{condition:12} lỗi {s['weaknesses']:2}  thấy {s['found']:2}  một phần "
              f"{s['partly']:2}  mù {s['blind']:2}  trấn an sai {s['not_seen']:2}  báo nhầm "
              f"{s['false_alarms']}  phủ định dứt khoát {s['definite_negative_share']:.2f}")


if __name__ == "__main__":
    main()
