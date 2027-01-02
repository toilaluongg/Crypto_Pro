"""Offline enrichment from the primary-source snapshot built by `keynonce-guard intel-sync`.

No network at scan time; the snapshot carries per-record provenance (URL, SHA-256).

Enrichment is context for humans: it never changes finding status, severity or confidence.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from .models import Finding

INTEL_PATH = Path(__file__).resolve().parent / "resources" / "threat_intel.json"
BANNER_VERSION = re.compile(r"(OpenSSH)_(\d+)\.(\d+)")


@lru_cache(maxsize=1)
def load_intel() -> dict[str, Any]:
    return json.loads(INTEL_PATH.read_text(encoding="utf-8"))


def _version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split(".") if part.isdigit())


def _observed_products(finding: Finding) -> dict[str, tuple[int, ...]]:
    products: dict[str, tuple[int, ...]] = {}
    for occurrence in finding.evidence.get("occurrences", []):
        match = BANNER_VERSION.search(str(occurrence.get("server_banner", "")))
        if match:
            products[match.group(1)] = (int(match.group(2)), int(match.group(3)))
    return products


def _versions(finding: Finding) -> set[str]:
    return {str(o.get("version")) for o in finding.evidence.get("occurrences", [])
            if o.get("version")}


def enrich(finding: Finding) -> dict[str, Any]:
    intel = load_intel()
    reasons = set(finding.evidence.get("reason_codes", []))
    products = _observed_products(finding)
    versions = _versions(finding)
    cves: list[dict[str, Any]] = []
    for entry in intel["cves"]:
        if not reasons & set(entry["reasons"]):
            continue
        when = entry.get("when_version")
        if when and not versions & set(when):
            continue
        match, observed, range_source = "weakness_class_candidate", None, None
        for affected in entry.get("affected_ranges", []):
            observed = products.get(affected["product"])
            if observed is None:
                continue
            range_source = affected["range_source"]
            if affected.get("fixed_in"):
                inside = observed < _version_tuple(affected["fixed_in"])
            else:
                inside = observed <= _version_tuple(affected["last_affected"] or "0")
            match = "version_in_affected_range" if inside else "version_not_affected"
            break
        cves.append({"id": entry["id"], "title": entry["title"], "cwe": entry["cwe"],
                     "cvss": entry.get("cvss"), "match": match, "range_source": range_source,
                     "observed_version": ".".join(map(str, observed)) if observed else None,
                     "source_url": entry["provenance"][0]["url"]})
    for vuln in finding.evidence.get("vulnerabilities", []):  # dependency scans (OSV records)
        component = finding.evidence.get("component", {})
        cves.append({"id": (vuln.get("cves") or [vuln["id"]])[0], "title": vuln.get("summary"),
                     "cwe": ", ".join(vuln.get("cwes") or []) or None,
                     "cvss": (vuln.get("cvss") or [None])[0],
                     "match": "version_in_affected_range" if vuln.get("match") == "applicable"
                     else vuln.get("match"),
                     "range_source": f"OSV {vuln['id']}",
                     "observed_version": component.get("version"),
                     "kev": bool(vuln.get("kev")),
                     "source_url": vuln.get("source_url")})
    techniques = [
        {"id": tid, **intel["attack"][tid], "hunt": intel["hunts"].get(tid),
         "attack_version": intel["attack_provenance"]["version"]}
        for tid in intel["rule_attack"].get(finding.rule_id, [])
        if any((intel["hunts"].get(tid) or {}).get("only_reasons_with", "") in r
               for r in reasons or {""})
    ]
    return {
        "snapshot_id": intel["snapshot_id"],
        "cwe": finding.cwe_id,
        "candidate_cves": cves,
        "attack_techniques": techniques,
        "note": "Enrichment không thay đổi status/severity/confidence của finding.",
    }
