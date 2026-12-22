"""Score the capture rules against the answers in Suricata's own regression tests.

Every test of suricata-verify (MIT, https://github.com/OISF/suricata-verify) is a capture and the
decoded fields that Suricata must produce for it. A field such as ``krb5.weak_encryption: true``
or ``tls.version: TLSv1`` says whether the capture holds a weakness that this project reports.
The answers below were chosen before the first run. The captures are not copied here.

    git clone --depth 1 https://github.com/OISF/suricata-verify DIR
    python scripts/evaluate_suricata.py DIR --out result.json [--show]
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import subprocess
import tempfile
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from pathlib import Path

import yaml

from keynonce_guard.capture.service import CaptureScanService
from keynonce_guard.config import Settings
from keynonce_guard.metrics import wilson_interval

KINDS = {
    "cleartext_credentials": lambda f: f.rule_id == "KN018",
    "legacy_tls": lambda f: f.rule_id == "KN010" and any(
        "VERSION" in r for r in f.evidence["reason_codes"]),
    "weak_cipher": lambda f: f.rule_id == "KN010" and any(
        r.startswith(("WEAK_CIPHER", "EXPORT", "NO_FORWARD_SECRECY_RSA", "ANONYMOUS"))
        for r in f.evidence["reason_codes"]),
    "weak_ssh": lambda f: f.rule_id == "KN016",
    "weak_kerberos": lambda f: f.rule_id == "KN038" and f.evidence["protocol"] == "Kerberos",
    "weak_ike": lambda f: f.rule_id == "KN038" and f.evidence["protocol"] == "IKE",
}


def answers(match: dict) -> list[tuple[str, bool]]:
    """(kind, present) that one expected event states."""
    out = []
    if "mqtt.connect.flags.password" in match:
        out.append(("cleartext_credentials", bool(match["mqtt.connect.flags.password"])))
    if str(match.get("snmp.version")) in ("1", "2"):
        out.append(("cleartext_credentials", True))
    if str(match.get("snmp.version")) == "3":
        out.append(("cleartext_credentials", False))
    if "PASS" in (match.get("ftp.command"), match.get("pop3.request.command")):
        out.append(("cleartext_credentials", True))
    if "tls.version" in match:
        version = str(match["tls.version"])
        out.append(("legacy_tls", version.startswith(("SSL", "TLSv1", "TLS 1.0", "TLS 1.1"))))
    for field in ("krb5.weak_encryption", "krb5.ticket_weak_encryption"):
        if field in match:
            out.append(("weak_kerberos", bool(match[field])))
    ike = " ".join(str(match.get(k, "")) for k in ("ike.alg_enc", "ike.alg_dh", "ike.alg_hash"))
    if "1024" in ike or "768" in ike or "EncDes" in ike or "Enc3Des" in ike or "Md5" in ike:
        out.append(("weak_ike", True))
    if "weak crypto" in str(match.get("alert.signature", "")).lower():
        out.append(("weak_ike", True))
    return out


def load(root: Path) -> dict[Path, dict[str, bool]]:
    """capture -> what its tests say. Present in one expected event is enough."""
    expected: dict[str, tuple[Path, dict[str, bool]]] = {}
    for test in sorted(root.glob("tests/**/test.yaml")):
        try:
            body = yaml.safe_load(test.read_text("utf-8")) or {}
        except yaml.YAMLError:
            continue
        said = []
        for check in body.get("checks") or []:
            rule = check.get("filter") if isinstance(check, dict) else None
            if isinstance(rule, dict) and rule.get("count") != 0:
                said += answers(rule.get("match") or {})
        named = body.get("pcap")
        captures = [test.parent / named] if isinstance(named, str) else sorted(
            p for p in test.parent.iterdir() if p.suffix in (".pcap", ".pcapng"))
        if not said or len(captures) != 1 or not captures[0].is_file():
            continue
        digest = hashlib.sha256(captures[0].read_bytes()).hexdigest()
        _, row = expected.setdefault(digest, (captures[0], {}))
        for kind, present in said:
            row[kind] = row.get(kind, False) or present
    return {path.resolve(): row for path, row in expected.values()}


def scan(path: Path) -> tuple[list[str], dict[str, list[str]], str]:
    data = path.read_bytes()
    if path.suffix == ".gz":
        data = gzip.decompress(data)
    with tempfile.TemporaryDirectory() as tmp:
        settings = replace(Settings.from_env(), db_path=Path(tmp) / "x.sqlite", ai_enabled=False,
                           offline=True)
        try:
            found = CaptureScanService(settings, None).scan_uploads(
                [(path.stem + ".pcap", data)]).findings
        except Exception as exc:  # noqa: BLE001 - a crash is a result of the measurement
            return [], {}, f"{type(exc).__name__}: {exc}"[:200]
    why = {k: sorted({r for f in found if test(f) for r in f.evidence["reason_codes"]})
           for k, test in KINDS.items()}
    return [k for k, reasons in why.items() if reasons], why, ""


def score(expected: dict[Path, dict[str, bool]], root: Path, source: str, license_: str,
          out: Path | None, show: bool) -> None:
    with ProcessPoolExecutor(max(1, (os.cpu_count() or 2) - 1)) as pool:
        results = dict(zip(expected, pool.map(scan, expected, chunksize=4), strict=True))
    table, wrong = {}, []
    for kind in KINDS:
        count = dict.fromkeys(("tp", "fn", "fp", "tn"), 0)
        for path, row in expected.items():
            if kind not in row:
                continue
            hit = kind in results[path][0]
            cell = ("tp" if hit else "fn") if row[kind] else ("fp" if hit else "tn")
            count[cell] += 1
            if cell in ("fn", "fp"):
                wrong.append((cell, kind, str(path.relative_to(root.resolve())),
                              results[path][1].get(kind) or results[path][2]))
        positives = count["tp"] + count["fn"]
        if sum(count.values()):
            table[kind] = {**count, "recall_ci95": wilson_interval(count["tp"], positives)
                           if positives else None}
    report = {"source": source, "license": license_,
              "commit": subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                                       check=True, capture_output=True, text=True).stdout.strip(),
              "captures": len(expected),
              "unreadable": [r[2] for r in results.values() if r[2]],
              "kinds": table, "wrong": wrong}
    if out:
        out.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", "utf-8")
    for kind, row in table.items():
        print(f"{kind:24}", {k: row[k] for k in ("tp", "fn", "fp", "tn")})
    print("captures", len(expected), "unreadable", report["unreadable"][:5])
    for row in wrong if show else ():
        print(*row)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("suricata", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--show", action="store_true", help="list the wrong answers")
    args = parser.parse_args()
    score(load(args.suricata), args.suricata, "https://github.com/OISF/suricata-verify", "MIT",
          args.out, args.show)


if __name__ == "__main__":
    main()
