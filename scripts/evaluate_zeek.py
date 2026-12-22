"""Score the capture rules against the logs that Zeek's own tests expect.

Each test of Zeek (BSD, https://github.com/zeek/zeek, testing/btest) runs Zeek on a capture and
compares its logs with a stored baseline. The logs name the TLS version and cipher, the Kerberos
encryption type, the SSH algorithms and the passwords that were seen, so they say which captures
hold a weakness. The meaning of each field below was fixed before the first run.

    git clone --depth 1 https://github.com/zeek/zeek DIR
    python scripts/evaluate_zeek.py DIR --out result.json [--show]
"""

from __future__ import annotations

import argparse
import hashlib
import re
from collections.abc import Iterator
from pathlib import Path

from evaluate_suricata import score

TRACE = re.compile(r"-r\s+\$\{?TRACES\}?/(\S+)")
OLD_TLS = {"SSLv2", "SSLv3", "TLSv10", "TLSv11", "DTLSv10"}
NEW_TLS = {"TLSv12", "TLSv13", "DTLSv12", "DTLSv13"}
WEAK_SUITE = re.compile(r"RC4|3DES|_DES|EXPORT|NULL|_anon_|^TLS_RSA_WITH_")


def rows(path: Path) -> Iterator[dict[str, str]]:
    names: list[str] = []
    for line in path.read_text("utf-8", "replace").splitlines():
        if line.startswith("#fields"):
            names = line.split("\t")[1:]
        elif line.startswith(("ts\t", "id.orig_h\t")) and not names:
            names = line.split("\t")
        elif line and not line.startswith("#") and names:
            yield dict(zip(names, line.split("\t"), strict=False))


def _known(value: str | None) -> bool:
    return value not in (None, "", "-", "(empty)")


def answers(log: str, row: dict[str, str]) -> Iterator[tuple[str, bool]]:
    if log == "ssl":
        if row.get("version") in OLD_TLS | NEW_TLS:
            yield "legacy_tls", row["version"] in OLD_TLS
        if _known(row.get("cipher")) and not row["cipher"].startswith("unknown"):
            yield "weak_cipher", bool(WEAK_SUITE.search(row["cipher"]))
    elif log == "kerberos" and _known(row.get("cipher")):
        yield "weak_kerberos", row["cipher"].startswith(("rc4", "des", "arcfour"))
    elif log == "snmp" and _known(row.get("version")):
        yield "cleartext_credentials", row["version"] in ("1", "2c")
    elif log == "ftp" and _known(row.get("password")):
        # RFC 1635: the password of an anonymous login is not a secret
        yield "cleartext_credentials", row.get("user") not in ("anonymous", "ftp")
    elif log == "http" and _known(row.get("username")) or log == "ldap" and row.get("message_type") == "bind simple" and _known(row.get("argument")):
        yield "cleartext_credentials", True
    elif log == "ssh":
        chosen = [row.get(k, "") for k in ("cipher_alg", "mac_alg", "kex_alg", "host_key_alg")]
        if row.get("version") == "1" or any(re.search(
                "3des|arcfour|blowfish|md5|group1-|ssh-dss", c) for c in chosen):
            yield "weak_ssh", True


def load(root: Path) -> dict[Path, dict[str, bool]]:
    base = root / "testing" / "btest"
    tests: dict[str, Path] = {}
    for test in base.rglob("*"):
        if test.is_file() and test.suffix in (".test", ".zeek", ".sh", ".btest") \
                and test.parts[len(base.parts)] not in ("Baseline", "Traces"):
            tests[".".join(test.relative_to(base).with_suffix("").parts)] = test
    expected: dict[str, tuple[Path, dict[str, bool]]] = {}
    for folder in sorted((base / "Baseline").iterdir()):
        test = tests.get(folder.name)
        if test is None:
            continue
        traces = set(TRACE.findall(test.read_text("utf-8", "replace")))
        if len(traces) != 1:  # which capture a log belongs to must be certain
            continue
        trace = base / "Traces" / traces.pop()
        if not trace.is_file():
            continue
        said = [a for log in ("ssl", "kerberos", "snmp", "ftp", "http", "ldap", "ssh")
                if (folder / f"{log}.log").is_file()
                for row in rows(folder / f"{log}.log") for a in answers(log, row)]
        if said:
            digest = hashlib.sha256(trace.read_bytes()).hexdigest()
            _, row = expected.setdefault(digest, (trace, {}))
            for kind, present in said:
                row[kind] = row.get(kind, False) or present
    return {path.resolve(): row for path, row in expected.values()}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("zeek", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--show", action="store_true", help="list the wrong answers")
    args = parser.parse_args()
    score(load(args.zeek), args.zeek, "https://github.com/zeek/zeek", "BSD-3-Clause",
          args.out, args.show)


if __name__ == "__main__":
    main()
