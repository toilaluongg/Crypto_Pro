"""Fetch crypto-weakness CVEs from the NVD CVE API 2.0 and store a normalised, pinned subset.

Selection: every CVE the API returns for the CWE seeds of the topic (§15) that NVD can filter on,
plus phrase queries for the seeds NVD does not index. Labels are the CWEs in the NVD record (NVD
analyst or CNA); the project does not relabel anything. Text is data, never instructions.

Usage: python -I scripts/build_nvd_cwe_corpus.py corpus/cve
"""

from __future__ import annotations

import gzip
import hashlib
import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlencode

from keynonce_guard.intel_sync import http_fetch

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SEEDS = ("CWE-321", "CWE-323", "CWE-324", "CWE-326", "CWE-327", "CWE-331", "CWE-338", "CWE-340")
PHRASES = ("nonce reuse", "hard-coded cryptographic key", "hardcoded encryption key",
           "initialization vector", "insufficient entropy", "predictable token")


def fetch_all(params: dict[str, str]) -> list[dict]:
    items, start = [], 0
    while True:
        query = urlencode({**params, "resultsPerPage": 2000, "startIndex": start})
        for attempt in range(5):
            try:
                page = json.loads(http_fetch(f"{API}?{query}"))
                break
            except (OSError, ValueError):
                if attempt == 4:
                    raise
                time.sleep(10 * (attempt + 1))
        items += page["vulnerabilities"]
        start += page["resultsPerPage"]
        time.sleep(6.5)  # public rate limit: 5 requests per 30 s
        if start >= page["totalResults"] or not page["vulnerabilities"]:
            return items


def normalise(item: dict) -> dict | None:
    cve = item["cve"]
    if cve.get("vulnStatus") == "Rejected":
        return None
    text = next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")
    cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w["description"]
                   if d["value"].startswith("CWE-")})
    products = sorted({":".join(m["criteria"].split(":")[3:5]) for c in cve.get(
        "configurations", []) for n in c["nodes"] for m in n["cpeMatch"] if m["vulnerable"]})
    return {"id": cve["id"], "published": cve["published"][:10], "description": text,
            "cwes": cwes, "products": products[:10]}


def main() -> None:
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    rows: dict[str, dict] = {}
    counts = {}
    for label, params in [*((s, {"cweId": s}) for s in SEEDS),
                          *((f'"{p}"', {"keywordSearch": p, "keywordExactMatch": ""})
                            for p in PHRASES)]:
        found = [r for r in map(normalise, fetch_all(params)) if r]
        counts[label] = len(found)
        for r in found:  # how a record was selected matters: phrase queries favour text rules
            kept = rows.setdefault(r["id"], {**r, "selected_by": []})
            kept["selected_by"] = sorted({*kept["selected_by"],
                                          "cwe" if "cweId" in params else "phrase"})
        print(label, len(found), len(rows), flush=True)
    data = "".join(json.dumps(rows[k], sort_keys=True, ensure_ascii=False) + "\n"
                   for k in sorted(rows)).encode()
    (out / "nvd-crypto.jsonl.gz").write_bytes(gzip.compress(data, mtime=0))
    (out / "manifest.json").write_text(json.dumps({
        "schema_version": 1, "source": API, "retrieved_at": datetime.now(UTC).isoformat(),
        "queries": counts, "records": len(rows), "sha256_uncompressed":
        hashlib.sha256(data).hexdigest(), "license": "NVD data is a U.S. government work, public "
        "domain; this product uses the NVD API but is not endorsed or certified by the NVD.",
        "labels": "CWEs as published in the NVD record; not relabelled"}, indent=2) + "\n",
        encoding="utf-8")


if __name__ == "__main__":
    main()
