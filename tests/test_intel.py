from __future__ import annotations

import json
from pathlib import Path

import pytest

from keynonce_guard.intel import enrich, load_intel
from keynonce_guard.intel_sync import IntelSyncError, cve_list_url, sync
from keynonce_guard.models import Finding, Location

CVE_TEMPLATE = "https://cve.example/{year}/{bucket}/{cve_id}.json"


def _record(cve_id: str, description: str, state: str = "PUBLISHED") -> bytes:
    return json.dumps({
        "cveMetadata": {"cveId": cve_id, "state": state, "datePublished": "2023-12-18",
                        "dateUpdated": "2024-01-01"},
        "containers": {
            "cna": {"descriptions": [{"lang": "en", "value": description}], "affected": []},
            "adp": [{"providerMetadata": {"shortName": "CISA-ADP"},
                     "problemTypes": [{"descriptions": [{"cweId": "CWE-354"}]}],
                     "metrics": [{"cvssV3_1": {"version": "3.1", "baseScore": 5.9,
                                               "baseSeverity": "MEDIUM", "vectorString": "V"}}]}],
        },
    }).encode()


def _attack_bundle(revoked: bool) -> bytes:
    old = {"type": "attack-pattern", "id": "attack-pattern--old", "name": "Downgrade Attack",
           "revoked": revoked, "external_references": [
               {"source_name": "mitre-attack", "external_id": "T1562.010", "url": "u-old"}],
           "kill_chain_phases": [{"kill_chain_name": "mitre-attack",
                                  "phase_name": "defense-evasion"}]}
    new = {"type": "attack-pattern", "id": "attack-pattern--new", "name": "Downgrade Attack",
           "external_references": [
               {"source_name": "mitre-attack", "external_id": "T1689", "url": "u-new"}],
           "kill_chain_phases": [{"kill_chain_name": "mitre-attack",
                                  "phase_name": "defense-impairment"}]}
    rel = {"type": "relationship", "relationship_type": "revoked-by",
           "source_ref": "attack-pattern--old", "target_ref": "attack-pattern--new"}
    return json.dumps({"objects": [old, new, rel]}).encode()


def _watchlist(tmp_path: Path) -> Path:
    path = tmp_path / "watch.json"
    path.write_text(json.dumps({
        "sources": {"cve_list": CVE_TEMPLATE, "nvd": "https://nvd.example/{cve_id}",
                    "attack_index": "https://attack.example/index.json"},
        "cves": [{"id": "CVE-2023-48795", "reasons": ["SSH_PREFIX_TRUNCATION_EXPOSURE_NO_STRICT_KEX"],
                  "product": "OpenSSH"}],
        "rule_attack": {"KN011": ["T1562.010"]},
        "hunts": {"T1562.010": {"hypothesis": "h", "benign_control": "b"}},
    }))
    return path


def _fetcher(state: str = "PUBLISHED"):
    pages = {
        cve_list_url(CVE_TEMPLATE, "CVE-2023-48795"): _record(
            "CVE-2023-48795", "Terrapin, found in OpenSSH before 9.6 and Win32-OpenSSH before "
            "9.5.0.0 and other products.", state),
        "https://attack.example/index.json": json.dumps({"collections": [{
            "name": "Enterprise ATT&CK",
            "versions": [{"version": "20.1", "url": "https://attack.example/ent.json"}]}]}).encode(),
        "https://attack.example/ent.json": _attack_bundle(revoked=True),
    }
    return lambda url: pages[url]


def test_sync_copies_facts_from_records_with_provenance(tmp_path: Path) -> None:
    out = tmp_path / "intel.json"
    snapshot = sync(_fetcher(), watchlist_path=_watchlist(tmp_path), output=out)
    cve = snapshot["cves"][0]
    assert cve["cwe"] == ["CWE-354"] and cve["cvss"]["base_score"] == 5.9
    # Only the plain OpenSSH range is taken; "Win32-OpenSSH" is a different product.
    assert cve["affected_ranges"] == [{"product": "OpenSSH", "fixed_in": "9.6",
                                       "last_affected": None,
                                       "range_source": "cve_record.description"}]
    assert cve["provenance"][0]["sha256"].startswith("sha256:")
    assert cve["provenance"][0]["url"].endswith("/2023/48xxx/CVE-2023-48795.json")
    # Revoked technique follows ATT&CK's revoked-by relationship to its replacement.
    assert snapshot["rule_attack"] == {"KN011": ["T1689"]}
    assert snapshot["attack"]["T1689"]["tactic"] == "defense-impairment"
    assert snapshot["attack_provenance"]["revoked_remapped"] == {"T1562.010": "T1689"}
    assert json.loads(out.read_text())["snapshot_id"].endswith("attack-20.1")


def test_sync_rejects_unpublished_records(tmp_path: Path) -> None:
    with pytest.raises(IntelSyncError):
        sync(_fetcher(state="REJECTED"), watchlist_path=_watchlist(tmp_path), output=None)


def test_shipped_snapshot_has_primary_source_provenance_for_every_fact() -> None:
    intel = load_intel()
    watch = json.loads((Path(__file__).parents[1] / "src/keynonce_guard/resources/"
                        "intel_watchlist.json").read_text())
    assert {c["id"] for c in intel["cves"]} == {c["id"] for c in watch["cves"]}
    for cve in intel["cves"]:
        assert cve["provenance"][0]["url"].startswith(
            "https://raw.githubusercontent.com/CVEProject/cvelistV5/")
        assert cve["provenance"][0]["sha256"].startswith("sha256:")
        assert cve["description"]
    assert intel["attack_provenance"]["url"].startswith(
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/")
    used = {t for ids in intel["rule_attack"].values() for t in ids}
    assert used <= set(intel["attack"])


def _ssh_finding(banner: str) -> Finding:
    return Finding(scan_id="CS-x", rule_id="KN016", category="weak_ssh_configuration",
                   severity="medium", confidence="high", status="needs_review",
                   location=Location(path="a.pcap", line=1, column=0),
                   evidence={"reason_codes": ["SSH_PREFIX_TRUNCATION_EXPOSURE_NO_STRICT_KEX"],
                             "occurrences": [{"server_banner": banner}]},
                   recommendation="r")


def test_version_match_uses_imported_affected_range() -> None:
    inside = enrich(_ssh_finding("SSH-2.0-OpenSSH_9.3"))["candidate_cves"][0]
    outside = enrich(_ssh_finding("SSH-2.0-OpenSSH_9.6"))["candidate_cves"][0]
    unknown = enrich(_ssh_finding("SSH-2.0-dropbear_2022.83"))["candidate_cves"][0]
    assert inside["id"] == "CVE-2023-48795"
    assert inside["match"] == "version_in_affected_range"
    assert outside["match"] == "version_not_affected"
    assert unknown["match"] == "weakness_class_candidate"
