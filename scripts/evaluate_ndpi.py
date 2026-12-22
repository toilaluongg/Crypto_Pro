"""Compare the capture rules with nDPI, an independent traffic analyser, on its own test captures.

nDPI publishes about 700 real captures, each with the result that its analyser gives per flow
(LGPL-3.0, https://github.com/ntop/nDPI, tests/cfgs/default). The captures are not copied here.

    git clone --depth 1 https://github.com/ntop/nDPI DIR
    python scripts/evaluate_ndpi.py DIR --out result.json [--show a]

The unit is one service (capture, server address, port) and one kind of weakness. nDPI is a
reference, not the truth: every disagreement has to be read. Captures are split by the hash of
their name: half "a" may be read to improve the rules, half "b" is only measured.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from pathlib import Path

from keynonce_guard.capture.service import CaptureScanService
from keynonce_guard.config import Settings
from keynonce_guard.metrics import wilson_interval

# kind -> nDPI risks. "legacy_tls" and the others are the kinds that both tools claim to report.
RISKS = {
    "cleartext_credentials": ("Clear-Text Credentials",),
    "legacy_tls": ("Obsolete TLS (v1.1 or older)",),
    "weak_cipher": ("Weak TLS Cipher",),
    "certificate_date": ("TLS Cert Expired",),
    "certificate_name": ("TLS Cert Mismatch",),
    "legacy_ssh": ("SSH Obsolete Cli Vers/Cipher", "SSH Obsolete Ser Vers/Cipher"),
}
FLOW = re.compile(r"^\s*\d+\s+(TCP|UDP) (\S+):(\d+) (<->|->) (\S+):(\d+) (.*)$")


def kind_of(rule: str, reason: str) -> str | None:
    if rule == "KN018":
        return "cleartext_credentials"
    if rule == "KN016":
        return "legacy_ssh"
    if rule == "KN038":
        return "weak_kerberos" if reason.startswith("KERBEROS") else "weak_ike"
    if rule == "KN010":
        if "VERSION" in reason:
            return "legacy_tls"
        if reason.startswith(("WEAK_CIPHER", "EXPORT", "NO_FORWARD_SECRECY_RSA")):
            return "weak_cipher"
    if rule == "KN015":
        if "EXPIRED" in reason or "NOT_YET" in reason:
            return "certificate_date"
        if "NAME" in reason:
            return "certificate_name"
    return None


def reference(path: Path) -> dict[tuple[str, frozenset[str]], str]:
    """(kind, both ends of the flow) -> the reference's own explanation."""
    found = {}
    for line in path.read_text("utf-8", "replace").splitlines():
        flow = FLOW.match(line)
        if not flow:
            continue
        rest = flow[7]
        ends = frozenset((f"{flow[2].strip('[]')}:{flow[3]}", f"{flow[5].strip('[]')}:{flow[6]}"))
        why = re.search(r"\[Risk Info: ([^\]]*)", rest)
        for kind, names in RISKS.items():
            if any(f"** {name} **" in rest for name in names):
                found[kind, ends] = why[1] if why else ""
    return found


def scan(path: Path) -> tuple[dict[str, set[str]], str]:
    """kind -> services that this project reports."""
    out: dict[str, set[str]] = {}
    with tempfile.TemporaryDirectory() as tmp:
        settings = replace(Settings.from_env(), db_path=Path(tmp) / "x.sqlite", ai_enabled=False,
                           offline=True)
        try:
            result = CaptureScanService(settings, None).scan_uploads(
                [(path.stem + (".pcapng" if path.suffix.lower() == ".pcapng" else ".pcap"), path.read_bytes())])
        except Exception as exc:  # noqa: BLE001 - a crash is a result of the measurement
            return {}, f"{type(exc).__name__}: {exc}"[:200]
    for finding in result.findings:
        ev = finding.evidence
        servers = {ev["server"]} if ev.get("server") else {
            re.split("[/<]", e, maxsplit=1)[0] for e in ev.get("endpoints", [])}
        for reason in ev["reason_codes"]:
            kind = kind_of(finding.rule_id, reason)
            if kind:
                out.setdefault(kind, set()).update(s.replace("[", "").replace("]", "")
                                                   for s in servers)
    return out, ""


def compare(job: tuple[Path, Path]) -> dict:
    capture, expected = job
    ref = reference(expected)
    ours, error = scan(capture)
    rows = {}
    for kind in RISKS:
        mine = ours.get(kind, set())
        theirs = {ends: why for (k, ends), why in ref.items() if k == kind}
        both = {s for s in mine if any(s in ends for ends in theirs)}
        # one missed service may have several flows: name it by its lowest port
        missed: dict[str, str] = {}
        for ends, why in theirs.items():
            if not ends & mine:
                missed.setdefault(min(ends, key=lambda e: int(e.rsplit(":", 1)[1])), why)
        rows[kind] = {"both": sorted(both), "only_reference": missed,
                      "only_ours": sorted(mine - both)}
    return {"capture": capture.name, "half": half(capture.name), "error": error, "rows": rows}


def half(name: str) -> str:
    return "ab"[hashlib.sha256(name.encode()).digest()[0] & 1]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("ndpi", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--show", choices=("a", "b"), help="list the disagreements of one half")
    args = parser.parse_args()
    base = args.ndpi / "tests" / "cfgs" / "default"
    jobs = [(p, base / "result" / f"{p.name}.out") for p in sorted((base / "pcap").iterdir())
            if (base / "result" / f"{p.name}.out").exists()]
    jobs.sort(key=lambda j: -j[0].stat().st_size)
    with ProcessPoolExecutor(max(1, (os.cpu_count() or 2) - 1)) as pool:
        done = list(pool.map(compare, jobs, chunksize=4))
    report = {"source": "https://github.com/ntop/nDPI", "license": "LGPL-3.0", "commit":
              subprocess.run(["git", "-C", str(args.ndpi), "rev-parse", "HEAD"], check=True,
                             capture_output=True, text=True).stdout.strip(),
              "captures": len(done), "unreadable": Counter(d["error"] for d in done if d["error"]),
              "halves": {}}
    for part in "ab":
        rows = [d for d in done if d["half"] == part]
        table = {}
        for kind in RISKS:
            count = {k: sum(len(d["rows"][kind][k]) for d in rows)
                     for k in ("both", "only_reference", "only_ours")}
            total = count["both"] + count["only_reference"]
            table[kind] = {**count, "found": round(count["both"] / total, 3) if total else None,
                           "ci95": wilson_interval(count["both"], total) if total else None}
        report["halves"][part] = {"captures": len(rows), "kinds": table}
    text = json.dumps(report, indent=1, ensure_ascii=False, default=list)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    for part, body in report["halves"].items():
        for kind, row in body["kinds"].items():
            print(part, f"{kind:24}", row["both"], "both,", row["only_reference"],
                  "only nDPI,", row["only_ours"], "only ours")
    print("unreadable", dict(report["unreadable"]))
    for d in sorted(done, key=lambda d: d["capture"]) if args.show else ():
        if d["half"] != args.show:
            continue
        for kind, row in d["rows"].items():
            for server, why in row["only_reference"].items():
                print("MISS", kind, d["capture"], server, why[:110])
            for server in row["only_ours"]:
                print("MORE", kind, d["capture"], server)


if __name__ == "__main__":
    main()
