"""Score the capture rules on any folder of captures, with Wireshark (tshark) as the reference.

A capture from the internet has no answers. tshark is an independent and widely used dissector, so
its fields say which TLS version, cipher suite, IKE proposal, Kerberos encryption type, SNMP
community or password was really on the wire. The meaning of each field was fixed before the first
run. The unit is one service (capture, address, port) and one kind of weakness.

    python scripts/evaluate_wireshark.py DIR [DIR ...] --skip SEEN_DIR --out result.json [--show]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from capture_reference import KINDS, reference
from evaluate_ndpi import scan

from keynonce_guard.metrics import wilson_interval

SUFFIXES = (".pcap", ".pcapng", ".cap")
def compare(path: Path) -> dict:
    truth = reference(path)
    ours, error = scan(path)
    rows = {}
    for kind in KINDS:
        mine = ours.get(kind, set())
        weak = {s for (k, s), bad in truth.items() if k == kind and bad}
        if kind == "weak_ike":  # either end may be named: compare conversations, not ends
            weak, mine = ({"conversation"} if weak else set()), ({"conversation"} if mine else set())
        clean = {s for (k, s), bad in truth.items() if k == kind and not bad}
        rows[kind] = {"both": sorted(weak & mine), "missed": sorted(weak - mine),
                      "only_ours": sorted(mine - weak), "silent_on_clean": len(clean - mine)}
    return {"capture": path.name, "error": error, "rows": rows}


def captures(folders: list[Path], skip: list[Path]) -> list[Path]:
    def digests(base: Path):
        for path in sorted(base.rglob("*")):
            if path.is_file() and path.suffix.lower() in SUFFIXES and ".git" not in path.parts:
                yield hashlib.sha256(path.read_bytes()).hexdigest(), path

    known = {digest for base in skip for digest, _ in digests(base)}
    chosen = {}
    for base in folders:
        for digest, path in digests(base):
            if digest not in known:
                chosen.setdefault(digest, path)
    return sorted(chosen.values(), key=lambda p: -p.stat().st_size)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("folders", type=Path, nargs="+")
    parser.add_argument("--skip", type=Path, nargs="*", default=[], help="captures already seen")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--show", action="store_true", help="list the disagreements")
    args = parser.parse_args()
    paths = captures(args.folders, args.skip)
    with ProcessPoolExecutor(max(1, (os.cpu_count() or 2) - 1)) as pool:
        done = list(pool.map(compare, paths))
    table = {}
    for kind in KINDS:
        count = {k: sum(len(d["rows"][kind][k]) for d in done)
                 for k in ("both", "missed", "only_ours")}
        total = count["both"] + count["missed"]
        table[kind] = {**count, "silent_on_clean": sum(
            d["rows"][kind]["silent_on_clean"] for d in done),
            "recall_ci95": wilson_interval(count["both"], total) if total else None}
        print(f"{kind:24}", {k: v for k, v in table[kind].items() if k != "recall_ci95"})
    errors = {d["capture"]: d["error"] for d in done if d["error"]}
    print("captures", len(done), "errors", errors)
    if args.out:
        args.out.write_text(json.dumps({"captures": len(done), "errors": errors, "kinds": table,
            "disagreements": [(d["capture"], k, r["missed"], r["only_ours"]) for d in done
                              for k, r in d["rows"].items() if r["missed"] or r["only_ours"]]},
            indent=1, ensure_ascii=False) + "\n", "utf-8")
    for d in done if args.show else ():
        for kind, row in d["rows"].items():
            for label, key in (("MISS", "missed"), ("MORE", "only_ours")):
                if row[key]:
                    print(label, kind, d["capture"], len(row[key]), row[key][:4])


if __name__ == "__main__":
    main()
