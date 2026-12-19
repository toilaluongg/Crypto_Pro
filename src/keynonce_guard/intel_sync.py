"""Import CVE and MITRE ATT&CK facts from their primary sources into a pinned snapshot.

Sources (primary, authoritative):
- CVE Program official CVE List (CVE JSON 5 records, CNA + ADP containers):
  github.com/CVEProject/cvelistV5
- NVD CVE API 2.0 (optional enrichment: CVSS + CPE version ranges), when reachable.
- MITRE ATT&CK STIX 2.1 bundles: github.com/mitre-attack/attack-stix-data

Only the analyst mapping in resources/intel_watchlist.json is project-authored. Every CVE or
technique fact in resources/threat_intel.json is copied from the fetched record, with the source
URL, retrieval time and SHA-256 of the raw bytes, so it can be re-verified.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import ssl
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

RESOURCES = Path(__file__).resolve().parent / "resources"
WATCHLIST = RESOURCES / "intel_watchlist.json"
SNAPSHOT = RESOURCES / "threat_intel.json"
USER_AGENT = "keynonce-guard-intel-sync/1.0"
MAX_BYTES = 120 * 1024 * 1024

Fetcher = Callable[[str], bytes]


class IntelSyncError(RuntimeError):
    pass


def http_fetch(url: str) -> bytes:
    cafile = os.getenv("SSL_CERT_FILE") or os.getenv("REQUESTS_CA_BUNDLE")
    context = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=60, context=context) as response:
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise IntelSyncError(f"{url}: response too large")
    return data


def cve_list_url(template: str, cve_id: str) -> str:
    match = re.fullmatch(r"CVE-(\d{4})-(\d{4,})", cve_id)
    if not match:
        raise IntelSyncError(f"invalid CVE id {cve_id}")
    year, number = match.groups()
    return template.format(year=year, bucket=f"{int(number) // 1000}xxx", cve_id=cve_id)


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _cwes(containers: list[dict]) -> list[str]:
    found: list[str] = []
    for container in containers:
        for problem in container.get("problemTypes", []):
            for item in problem.get("descriptions", []):
                cwe = item.get("cweId")
                if cwe and cwe not in found:
                    found.append(cwe)
    return found


def _cvss(containers: list[dict]) -> dict | None:
    for container in containers:
        for metric in container.get("metrics", []):
            for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
                if key in metric:
                    data = metric[key]
                    return {"version": data.get("version"), "base_score": data.get("baseScore"),
                            "severity": data.get("baseSeverity"),
                            "vector": data.get("vectorString"),
                            "provider": container.get("providerMetadata", {}).get("shortName")}
    return None


def _ranges_from_affected(containers: list[dict], product: str) -> list[dict]:
    ranges = []
    for container in containers:
        for affected in container.get("affected", []):
            if product.lower() not in str(affected.get("product", "")).lower():
                continue
            for version in affected.get("versions", []):
                if version.get("status") != "affected":
                    continue
                bound = version.get("lessThan") or version.get("lessThanOrEqual")
                if bound:
                    ranges.append({"product": product, "fixed_in": version.get("lessThan"),
                                   "last_affected": version.get("lessThanOrEqual"),
                                   "range_source": "cve_record.affected"})
    return ranges


def _ranges_from_description(description: str, product: str) -> list[dict]:
    pattern = re.compile(rf"(?<![\w-]){re.escape(product)}\s+(?:before|prior to)\s+(\d+(?:\.\d+)+)", re.IGNORECASE)
    return [{"product": product, "fixed_in": m.group(1), "last_affected": None,
             "range_source": "cve_record.description"} for m in pattern.finditer(description)]


def _ranges_from_nvd(nvd: dict, product: str) -> list[dict]:
    ranges = []
    for vuln in nvd.get("vulnerabilities", []):
        for config in vuln.get("cve", {}).get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    cpe = match.get("criteria", "")
                    if f":{product.lower()}:" not in cpe or not match.get("vulnerable"):
                        continue
                    if match.get("versionEndExcluding") or match.get("versionEndIncluding"):
                        ranges.append({"product": product,
                                       "fixed_in": match.get("versionEndExcluding"),
                                       "last_affected": match.get("versionEndIncluding"),
                                       "range_source": "nvd.cpeMatch"})
    return ranges


def import_cve(entry: dict, sources: dict, fetch: Fetcher, use_nvd: bool,
               retrieved: str) -> dict:
    cve_id = entry["id"]
    url = cve_list_url(sources["cve_list"], cve_id)
    raw = fetch(url)
    record = json.loads(raw)
    meta = record.get("cveMetadata", {})
    if meta.get("cveId") != cve_id:
        raise IntelSyncError(f"{cve_id}: record id mismatch")
    if meta.get("state") != "PUBLISHED":
        raise IntelSyncError(f"{cve_id}: record state is {meta.get('state')}")
    cna = record["containers"]["cna"]
    containers = [cna, *record["containers"].get("adp", [])]
    description = next((d["value"] for d in cna.get("descriptions", [])
                        if d.get("lang", "").startswith("en")), "")
    provenance = [{"source": "CVE List (CVEProject/cvelistV5)", "url": url,
                   "sha256": _sha(raw), "retrieved_at": retrieved,
                   "record_updated": meta.get("dateUpdated")}]
    cvss = _cvss(containers)
    ranges: list[dict] = []
    product = entry.get("product")
    if use_nvd:
        nvd_url = sources["nvd"].format(cve_id=cve_id)
        nvd_raw = fetch(nvd_url)
        nvd = json.loads(nvd_raw)
        provenance.append({"source": "NVD CVE API 2.0", "url": nvd_url, "sha256": _sha(nvd_raw),
                           "retrieved_at": retrieved})
        if product:
            ranges = _ranges_from_nvd(nvd, product)
        metrics = (nvd.get("vulnerabilities") or [{}])[0].get("cve", {}).get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                data = metrics[key][0]["cvssData"]
                cvss = {"version": data.get("version"), "base_score": data.get("baseScore"),
                        "severity": data.get("baseSeverity") or metrics[key][0].get(
                            "baseSeverity"), "vector": data.get("vectorString"),
                        "provider": "NVD"}
                break
    if product and not ranges:
        ranges = (_ranges_from_affected(containers, product)
                  or _ranges_from_description(description, product))
    return {
        "id": cve_id,
        "title": cna.get("title") or description[:160],
        "description": description,
        "published": meta.get("datePublished"),
        "updated": meta.get("dateUpdated"),
        "cwe": _cwes(containers),
        "cvss": cvss,
        "affected_ranges": ranges,
        "reasons": entry["reasons"],
        "when_version": entry.get("when_version"),
        "provenance": provenance,
    }


def import_attack(technique_ids: set[str], sources: dict, fetch: Fetcher,
                  retrieved: str) -> tuple[dict, dict]:
    index_url = sources["attack_index"]
    index = json.loads(fetch(index_url))
    collection = next(c for c in index["collections"] if c["name"] == "Enterprise ATT&CK")
    version = collection["versions"][0]
    raw = fetch(version["url"])
    bundle = json.loads(raw)
    objects = bundle.get("objects", [])
    by_stix = {obj["id"]: obj for obj in objects if "id" in obj}
    revoked_by = {obj["source_ref"]: obj["target_ref"] for obj in objects
                  if obj.get("type") == "relationship"
                  and obj.get("relationship_type") == "revoked-by"}

    def external_id(obj: dict) -> str | None:
        ref = next((r for r in obj.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"), None)
        return ref.get("external_id") if ref else None

    patterns = {external_id(o): o for o in objects
                if o.get("type") == "attack-pattern" and external_id(o)}
    techniques: dict[str, dict] = {}
    remapped: dict[str, str] = {}
    missing: list[str] = []
    for requested in sorted(technique_ids):
        obj = patterns.get(requested)
        hops = 0
        while obj is not None and obj.get("revoked") and obj["id"] in revoked_by and hops < 5:
            obj, hops = by_stix.get(revoked_by[obj["id"]]), hops + 1
        if obj is None or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            missing.append(requested)
            continue
        current = external_id(obj)
        if current != requested:
            remapped[requested] = current
        ref = next(r for r in obj["external_references"] if r.get("source_name") == "mitre-attack")
        techniques[current] = {
            "name": obj["name"],
            "tactic": ", ".join(p["phase_name"] for p in obj.get("kill_chain_phases", [])
                                if p.get("kill_chain_name") == "mitre-attack"),
            "url": ref.get("url"),
            "modified": obj.get("modified"),
            "stix_id": obj["id"],
        }
    if missing:
        raise IntelSyncError(f"ATT&CK techniques missing or deprecated: {missing}")
    provenance = {"source": "MITRE ATT&CK STIX 2.1 (mitre-attack/attack-stix-data)",
                  "collection": collection["name"], "version": version["version"],
                  "url": version["url"], "sha256": _sha(raw), "retrieved_at": retrieved,
                  "revoked_remapped": remapped}
    return techniques, provenance


def sync(fetch: Fetcher = http_fetch, use_nvd: bool = False,
         watchlist_path: Path = WATCHLIST, output: Path | None = SNAPSHOT) -> dict[str, Any]:
    watch = json.loads(watchlist_path.read_text(encoding="utf-8"))
    retrieved = datetime.now(UTC).replace(microsecond=0).isoformat()
    sources = watch["sources"]
    cves = [import_cve(entry, sources, fetch, use_nvd, retrieved) for entry in watch["cves"]]
    technique_ids = {t for ids in watch["rule_attack"].values() for t in ids}
    techniques, attack_provenance = import_attack(technique_ids, sources, fetch, retrieved)
    remap = attack_provenance["revoked_remapped"]
    snapshot = {
        "schema_version": "2.0",
        "snapshot_id": f"intel-{retrieved[:10]}-attack-{attack_provenance['version']}",
        "generated_by": "keynonce-guard intel-sync",
        "retrieved_at": retrieved,
        "nvd_used": use_nvd,
        "notes": [
            "CVE/ATT&CK facts are copied from primary-source records listed in provenance.",
            ("Mappings reason->CVE and rule->technique are project analyst judgement "
             "(intel_watchlist.json): a CVE is a candidate unless an observed product version "
             "falls in an imported affected range."),
            "Enrichment never changes finding status, severity or confidence.",
        ],
        "cves": cves,
        "attack": techniques,
        "attack_provenance": attack_provenance,
        "rule_attack": {rule: [remap.get(t, t) for t in ids]
                        for rule, ids in watch["rule_attack"].items()},
        "hunts": {remap.get(t, t): text for t, text in watch["hunts"].items()},
    }
    if output is not None:
        output.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n",
                          encoding="utf-8")
    return snapshot
