"""Pin the MITRE CWE facts the rules rely on, copied from the official XML list.

Usage: python scripts/build_cwe_catalog.py CWEC_ZIP [OLDER_CWEC_ZIP ...]

Download: https://cwe.mitre.org/data/downloads.html (cwec_vX.Y.xml.zip). The first archive is
pinned; the others are only compared with it. Name, abstraction and mapping usage are copied;
the choice of CWE and the review notes live in src/keynonce_guard/cwe.py.
"""

from __future__ import annotations

import hashlib
import json
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from keynonce_guard.cwe import CATALOG
from keynonce_guard.rules import RULES


def read(path: Path) -> dict[str, Any]:
    with zipfile.ZipFile(path) as archive:
        name = archive.namelist()[0]
        root = ET.fromstring(archive.read(name))
    ns = "{" + root.tag[1:].split("}")[0] + "}"
    weaknesses = {}
    for node in root.iter(ns + "Weakness"):
        notes = node.find(ns + "Mapping_Notes")
        usage = notes.findtext(ns + "Usage") if notes is not None else None
        weaknesses["CWE-" + node.get("ID", "")] = {
            "name": node.get("Name"), "abstraction": node.get("Abstraction"),
            "status": node.get("Status"), "mapping_usage": usage,
            "suggested": ["CWE-" + s.get("CWE_ID", "") for s in node.iter(ns + "Suggestion")]}
    return {"version": root.get("Version"), "date": root.get("Date"), "file": name,
            "archive_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "weaknesses": weaknesses}


def main() -> None:
    pinned, *older = [read(Path(p)) for p in sys.argv[1:]]
    used = sorted({r.cwe_id for r in RULES.values() if r.cwe_id}, key=lambda c: int(c[4:]))
    pinned["weaknesses"] = {c: pinned["weaknesses"][c] for c in used}
    pinned["source"] = f"https://cwe.mitre.org/data/xml/cwec_v{pinned['version']}.xml.zip"
    pinned["compared_with"] = [{
        "version": o["version"], "date": o["date"], "archive_sha256": o["archive_sha256"],
        "usage_differs": [c for c in used if o["weaknesses"].get(c, {}).get("mapping_usage")
                          != pinned["weaknesses"][c]["mapping_usage"]]} for o in older]
    CATALOG.write_text(json.dumps(pinned, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
