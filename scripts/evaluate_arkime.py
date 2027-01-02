"""Score the capture rules against the sessions that Arkime's own tests expect.

Each capture of Arkime (Apache-2.0, https://github.com/arkime/arkime, tests/pcap) has a .test file
with the fields that Arkime must extract. The meaning of each field below was fixed before the
first run. Kerberos is left out: Arkime lists the types a client offers beside the type in use.

    git clone --depth 1 https://github.com/arkime/arkime DIR
    python scripts/evaluate_arkime.py DIR --out result.json [--show]
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from evaluate_suricata import score
from evaluate_zeek import WEAK_SUITE

OLD_TLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
WEAK_IKE = ("des", "md5", "modp768", "modp1024", "modp1536")


def _list(value: Any) -> list[str]:
    return [str(v) for v in (value if isinstance(value, list) else [] if value is None else [value])]


def answers(session: dict[str, Any]) -> Iterator[tuple[str, bool]]:
    tls, snmp = session.get("tls") or {}, session.get("snmp") or {}
    for version in _list(tls.get("version")):
        yield "legacy_tls", version in OLD_TLS
    for cipher in _list(tls.get("cipher")):
        yield "weak_cipher", bool(WEAK_SUITE.search(cipher))
    versions = _list(snmp.get("version"))
    if snmp.get("community") and set(versions) & {"1", "2"}:
        yield "cleartext_credentials", True
    elif versions and set(versions) == {"3"}:
        yield "cleartext_credentials", False
    kinds = _list((session.get("http") or {}).get("authType"))
    if kinds:
        yield "cleartext_credentials", "basic" in kinds
    if "simple" in _list((session.get("ldap") or {}).get("authtype")):
        yield "cleartext_credentials", True
    ike = session.get("isakmp") or {}
    chosen = [v.lower() for k in ("encryption", "hash", "dhGroup") for v in _list(ike.get(k))]
    if "1.0" in _list(ike.get("version")):
        yield "weak_ike", True
    elif chosen:
        yield "weak_ike", any(v.startswith(WEAK_IKE) or "md5" in v or "3des" in v for v in chosen)
    banners = _list((session.get("ssh") or {}).get("version"))
    if any(b.startswith("ssh-1.") and not b.startswith("ssh-1.99") for b in banners):
        yield "weak_ssh", True


def load(root: Path) -> dict[Path, dict[str, bool]]:
    expected = {}
    for test in sorted((root / "tests" / "pcap").glob("*.test")):
        trace = test.with_suffix(".pcap")
        if not trace.is_file():
            continue
        sessions = json.loads(test.read_text("utf-8")).get("sessions3") or []
        row: dict[str, bool] = {}
        for session in sessions:
            for kind, present in answers(session.get("body") or session):
                row[kind] = row.get(kind, False) or present
        if row:
            expected[trace.resolve()] = row
    return expected


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("arkime", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--show", action="store_true", help="list the wrong answers")
    args = parser.parse_args()
    score(load(args.arkime), args.arkime, "https://github.com/arkime/arkime", "Apache-2.0",
          args.out, args.show)


if __name__ == "__main__":
    main()
