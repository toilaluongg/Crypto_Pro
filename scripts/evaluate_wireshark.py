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
import re
import subprocess
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from evaluate_ndpi import scan
from evaluate_zeek import WEAK_SUITE

from keynonce_guard.metrics import wilson_interval

SUFFIXES = (".pcap", ".pcapng", ".cap")
KINDS = ("cleartext_credentials", "legacy_tls", "weak_cipher", "weak_kerberos", "weak_ike")
FIELDS = ["ip.src", "ipv6.src", "ip.dst", "ipv6.dst", "tcp.srcport", "udp.srcport", "tcp.dstport", "udp.dstport", "tls.handshake.type", "tls.handshake.version", "dtls.handshake.version", "tls.handshake.extensions.supported_version", "tls.handshake.ciphersuite", "dtls.handshake.ciphersuite", "kerberos.msg_type", "kerberos.etype", "isakmp.version", "isakmp.tf.id.encr", "isakmp.tf.id.dh", "isakmp.tf.id.integ", "isakmp.flag_r", "isakmp.rspi", "snmp.version", "snmp.community", "ftp.request.command", "ftp.request.arg", "pop.request.command", "http.authbasic", "imap.request.password", "smtp.auth.password", "ldap.simple", "mqtt.passwd", "socks.password", "telnet.data", "tcp.stream", "dtls.handshake.type", "http.request.method"]
FILTER = ("tls.handshake.type==2 || dtls.handshake.type==2 || kerberos.msg_type || isakmp || snmp"
          " || ftp.request || pop.request || imap || smtp || ldap || mqtt || socks || telnet"
          " || http.request")
WEAK_ETYPES = {1, 2, 3, 5, 7, 16, 23, 24}


def _numbers(row: dict[str, list[str]], *names: str) -> list[int]:
    return [int(v, 0) for n in names for v in row[n] if v]


def _suites() -> dict[int, str]:
    out = subprocess.run(["tshark", "-G", "values"], capture_output=True, text=True, check=False)
    found = {}
    for line in out.stdout.splitlines():
        part = line.split("\t")
        if len(part) >= 4 and part[1] == "tls.handshake.ciphersuite":
            found[int(part[2], 0)] = part[3]
    return found


SUITES = _suites()


def reference(path: Path) -> dict[tuple[str, str], bool]:
    """(kind, service) -> weak or not, for every service that tshark could judge."""
    command = ["tshark", "-n", "-r", str(path), "-Y", FILTER, "-T", "fields", "-E", "separator=/t",
               "-E", "aggregator=|"]
    for name in FIELDS:
        command += ["-e", name]
    out = subprocess.run(command, capture_output=True, check=False, timeout=900)
    seen: dict[tuple[str, str], bool] = {}
    users: dict[str, str] = {}

    def add(kind: str, service: str, weak: bool) -> None:
        seen[kind, service] = seen.get((kind, service), False) or weak

    for line in out.stdout.decode("utf-8", "replace").splitlines():
        cells = line.split("\t")
        if len(cells) != len(FIELDS):
            continue
        row = {n: c.split("|") if c else [] for n, c in zip(FIELDS, cells, strict=True)}

        def end(side: str, row=row) -> str:  # the innermost address of a tunnel comes last
            address = (row[f"ip.{side}"] or row[f"ipv6.{side}"] or [""])[-1]
            return f"{address}:{(row[f'tcp.{side}port'] or row[f'udp.{side}port'] or ['0'])[-1]}"

        source, target = end("src"), end("dst")
        if "2" in row["tls.handshake.type"] + row["dtls.handshake.type"]:
            old = _numbers(row, "tls.handshake.version", "dtls.handshake.version")
            new = _numbers(row, "tls.handshake.extensions.supported_version")
            if old:
                add("legacy_tls", source, not new and old[-1] in (0x2, 0x300, 0x301, 0x302, 0xFEFF))
            for number in _numbers(row, "tls.handshake.ciphersuite",
                                   "dtls.handshake.ciphersuite")[-1:]:
                if number in SUITES:
                    add("weak_cipher", source, bool(WEAK_SUITE.search(SUITES[number])))
        kinds, etypes = _numbers(row, "kerberos.msg_type"), _numbers(row, "kerberos.etype")
        if kinds and kinds[0] in (11, 13):
            add("weak_kerberos", source, bool(WEAK_ETYPES & set(etypes[-2:])))
        elif kinds and kinds[0] == 14 and len(etypes) >= 2:
            add("weak_kerberos", target, etypes[-2] in WEAK_ETYPES)
        if row["isakmp.version"]:
            answer = "1" in row["isakmp.flag_r"] or "True" in row["isakmp.flag_r"]
            if row["isakmp.version"][0] in ("0x10", "16"):
                for service in (source, target):
                    add("weak_ike", service, True)
            elif answer and row["isakmp.tf.id.encr"]:
                add("weak_ike", source, bool(
                    {1, 2, 3, 11} & set(_numbers(row, "isakmp.tf.id.encr"))
                    or {1, 2, 5, 22} & set(_numbers(row, "isakmp.tf.id.dh"))
                    or {1, 3} & set(_numbers(row, "isakmp.tf.id.integ"))))
        for version in _numbers(row, "snmp.version"):
            service = source if source.endswith((":161", ":162")) else target
            add("cleartext_credentials", service, version in (0, 1) and any(row["snmp.community"]))
        stream = (row["tcp.stream"] or [""])[0]
        for command_, value in zip(row["ftp.request.command"], row["ftp.request.arg"] or [""],
                                   strict=False):
            if command_.upper() == "USER":
                users[stream] = value.lower()
            # RFC 1635: the password of an anonymous login is not a secret
            add("cleartext_credentials", target, command_.upper() == "PASS"
                and users.get(stream) not in ("anonymous", "ftp"))
        if "PASS" in [c.upper() for c in row["pop.request.command"]] or any(
                any(row[n]) for n in ("http.authbasic", "imap.request.password",
                                      "smtp.auth.password", "ldap.simple", "mqtt.passwd",
                                      "socks.password")):
            add("cleartext_credentials", target, True)
        elif row["http.request.method"]:
            add("cleartext_credentials", target, False)
        if re.search(r"(?i)\bpassword:", "".join(row["telnet.data"])):
            add("cleartext_credentials", source, True)
    return seen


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
