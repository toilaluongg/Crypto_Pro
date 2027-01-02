"""Dependency scan (P0-REAL-02): inventory parsing, version applicability, KEV, E4 evaluation.

Every test runs offline against the pinned OSV/KEV snapshot in corpus/deps/vulndb; a fake
fetcher fails loudly if any code path tries the network.
"""

from __future__ import annotations

import io
import json
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from keynonce_guard.app import create_app
from keynonce_guard.config import Settings
from keynonce_guard.deps.evaluate import evaluate_dependencies
from keynonce_guard.deps.inventory import InventoryError, parse_inventory, parse_purl
from keynonce_guard.deps.service import DependencyRejected, DependencyScanService
from keynonce_guard.deps.versions import compare, in_osv_range
from keynonce_guard.deps.vulndb import VulnStore, assess
from keynonce_guard.ingest import UploadRejected
from keynonce_guard.report import build_report, render_html
from keynonce_guard.storage import EvidenceStore

ROOT = Path(__file__).parents[1]
SNAPSHOT = ROOT / "corpus" / "deps" / "vulndb"
EXAMPLES = ROOT / "examples" / "sbom"


def _no_network(url: str, body: bytes | None) -> bytes:
    raise AssertionError(f"unexpected network call to {url}")


def _settings(tmp_path: Path) -> Settings:
    return replace(Settings.from_env(), db_path=tmp_path / "db.sqlite", ai_enabled=False,
                   offline=True)


def _service(tmp_path: Path, store: EvidenceStore | None = None) -> DependencyScanService:
    vulns = VulnStore(tmp_path / "cache", fetch=_no_network, offline=True, seeds=(SNAPSHOT,))
    return DependencyScanService(_settings(tmp_path), store, vulns=vulns)


def _example(kind: str) -> list[tuple[str, bytes]]:
    return [(p.name, p.read_bytes()) for p in sorted((EXAMPLES / kind).iterdir())]


# ------------------------------------------------------------------ inventory parsers
@pytest.mark.parametrize(("name", "content", "expected_format", "expected"), [
    ("requirements.txt", b"cryptography==3.2  # pinned\nflask>=2.0\n-e .\n",
     "requirements", {("PyPI", "cryptography", "3.2"), ("PyPI", "flask", None)}),
    ("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "app"}, "node_modules/node-forge": {"version": "0.10.0"},
        "node_modules/a/node_modules/@scope/x": {"version": "1.0.0"}}}).encode(),
     "package-lock", {("npm", "node-forge", "0.10.0"), ("npm", "@scope/x", "1.0.0")}),
    ("go.mod", (b"module m\n\nrequire (\n\tgolang.org/x/crypto v0.17.0 // indirect\n)\n"
                b"require github.com/golang-jwt/jwt/v4 v4.4.1\n"),
     "go-mod", {("Go", "golang.org/x/crypto", "v0.17.0"),
                ("Go", "github.com/golang-jwt/jwt/v4", "v4.4.1")}),
    ("poetry.lock", b'[[package]]\nname = "PyJWT"\nversion = "1.7.1"\n',
     "poetry-lock", {("PyPI", "pyjwt", "1.7.1")}),
    ("Pipfile.lock", json.dumps({"default": {"rsa": {"version": "==4.0"}},
                                 "develop": {}}).encode(),
     "pipfile-lock", {("PyPI", "rsa", "4.0")}),
    ("bom.cdx.json", json.dumps({"bomFormat": "CycloneDX", "components": [
        {"purl": "pkg:maven/org.bouncycastle/bcprov-jdk15on@1.60"},
        {"purl": "pkg:npm/%40scope/x@2.0.0", "components": [
            {"purl": "pkg:pypi/ecdsa@0.13"}]}]}).encode(),
     "cyclonedx", {("Maven", "org.bouncycastle:bcprov-jdk15on", "1.60"),
                   ("npm", "@scope/x", "2.0.0"), ("PyPI", "ecdsa", "0.13")}),
    ("sbom.spdx.json", json.dumps({"spdxVersion": "SPDX-2.3", "packages": [
        {"name": "rsa", "externalRefs": [{"referenceType": "purl",
                                          "referenceLocator": "pkg:pypi/rsa@4.0"}]}]}).encode(),
     "spdx", {("PyPI", "rsa", "4.0")}),
])
def test_inventory_formats_are_parsed_as_data(name, content, expected_format, expected) -> None:
    components, fmt = parse_inventory(name, content)
    assert fmt == expected_format
    assert {(*c.key(), c.version) for c in components} == expected


def test_pom_properties_resolve_and_doctype_is_rejected() -> None:
    components, fmt = parse_inventory("pom.xml", (EXAMPLES / "vulnerable" / "pom.xml").read_bytes())
    assert fmt == "maven-pom"
    assert ("org.bouncycastle:bcprov-jdk15on", "1.60") in {(c.name, c.version) for c in components}
    xxe = (b'<?xml version="1.0"?><!DOCTYPE p [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
           b"<project><dependencies><dependency><groupId>&x;</groupId></dependency>"
           b"</dependencies></project>")
    with pytest.raises(InventoryError):
        parse_inventory("pom.xml", xxe)


def test_purl_parsing_handles_namespaces_and_qualifiers() -> None:
    assert parse_purl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar") == (
        "Maven", "org.apache.logging.log4j:log4j-core", "2.14.1")
    assert parse_purl("pkg:golang/golang.org/x/crypto@v0.17.0") == (
        "Go", "golang.org/x/crypto", "v0.17.0")
    assert parse_purl("not-a-purl") is None


# ------------------------------------------------------------------ version engine
def test_version_comparison_and_osv_ranges() -> None:
    assert compare("PyPI", "3.2", "3.10") < 0
    assert compare("PyPI", "1.0rc1", "1.0") < 0
    assert compare("Go", "v0.17.0", "v0.31.0") < 0
    assert compare("Maven", "2.14.1", "2.17.1") < 0
    events = [{"introduced": "0"}, {"fixed": "2.15.0"}, {"introduced": "2.16.0"},
              {"last_affected": "2.16.5"}]
    assert in_osv_range("Maven", "2.14.1", events)
    assert not in_osv_range("Maven", "2.15.3", events)
    assert in_osv_range("Maven", "2.16.5", events)
    assert not in_osv_range("Maven", "2.17.0", events)


def test_assessment_distinguishes_applicable_and_fixed_versions(tmp_path: Path) -> None:
    store = VulnStore(tmp_path, fetch=_no_network, offline=True, seeds=(SNAPSHOT,))
    log4shell = store.record("GHSA-jfh8-c2jp-5v3q")
    kev = store.kev()["catalog"]
    old, _ = parse_inventory("requirements.txt", b"")  # empty file is fine
    assert old == []
    vulnerable, _ = parse_inventory("bom.cdx.json", json.dumps({"bomFormat": "CycloneDX",
        "components": [{"purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
                       {"purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"}]}).encode())
    hit = assess(vulnerable[0], log4shell, kev)
    miss = assess(vulnerable[1], log4shell, kev)
    assert hit is not None and hit.match == "applicable"
    assert "CVE-2021-44228" in hit.cves and hit.kev and hit.kev["cve"] == "CVE-2021-44228"
    assert miss is not None and miss.match == "not_affected"


# ------------------------------------------------------------------ scan service
def test_vulnerable_inventory_yields_version_matched_findings_with_kev(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "db.sqlite")
    result = _service(tmp_path, store).scan_uploads(_example("vulnerable"))
    by_purl = {f.evidence["component"]["purl"]: f for f in result.findings}
    log4j = by_purl["pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"]
    assert log4j.severity == "critical"
    assert "CISA_KEV_KNOWN_EXPLOITED" in log4j.evidence["reason_codes"]
    assert {k["cve"] for k in log4j.evidence["kev"]} >= {"CVE-2021-44228"}
    crypto = by_purl["pkg:pypi/cryptography@3.2"]
    assert crypto.rule_id == "KN019" and crypto.cwe_id == "CWE-1395"
    assert "CRYPTO_RELEVANT_COMPONENT" in crypto.evidence["reason_codes"]
    assert crypto.evidence["recommended_version"]
    assert all(v["match"] == "applicable" for f in result.findings
               for v in f.evidence["vulnerabilities"])
    assert result.info["unpinned_components"] == ["PyPI:flask"]
    assert result.info["offline"] is True
    report = build_report(store, result.summary.scan_id, _settings(tmp_path))
    assert report["scan"]["kind"] == "sbom"
    assert report["release_gate"]["decision"] == "FAIL"
    assert any("không ghim version" in item for item in report["limitations"])
    html = render_html(report)
    assert "[KEV]" in html and "nâng lên" in html


def test_fixed_versions_are_not_linked_to_advisories(tmp_path: Path) -> None:
    """Hard negatives: same packages at fixed versions must produce no finding."""
    result = _service(tmp_path).scan_uploads(_example("hardened"))
    assert result.findings == []
    assert result.info["assessment_counts"]["applicable"] == 0
    assert result.info["assessment_counts"]["not_affected"] > 0


def test_duplicate_advisories_are_merged_by_cve(tmp_path: Path) -> None:
    result = _service(tmp_path).scan_uploads(
        [("requirements.txt", b"rsa==4.0\n")])
    (finding,) = result.findings
    cves = [tuple(v["cves"]) for v in finding.evidence["vulnerabilities"]]
    assert len(cves) == len(set(cves)), "GHSA and PYSEC copies of one CVE must merge"


def test_zip_traversal_and_unparseable_inventories_are_rejected(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("../evil/requirements.txt", "rsa==4.0\n")
    with pytest.raises(UploadRejected):
        _service(tmp_path).scan_uploads([("sbom.zip", buf.getvalue())])
    with pytest.raises(DependencyRejected):
        _service(tmp_path).scan_uploads([("bom.json", b"{not json")])


def test_api_sbom_scan_and_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(ROOT)  # default service finds the pinned snapshot from the project root
    client = TestClient(create_app(_settings(tmp_path)))
    files = [("files", (name, data)) for name, data in _example("vulnerable")]
    response = client.post("/api/v1/sbom/scans", files=files)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["summary"]["scan_id"].startswith("SB-")
    assert {f["rule_id"] for f in body["findings"]} == {"KN019"}
    report = client.get(f"/api/v1/scans/{body['summary']['scan_id']}/report").json()
    assert report["dependencies"]["component_count"] == body["dependencies"]["component_count"]
    bad = client.post("/api/v1/sbom/scans", files=[("files", ("x.json", b"{"))])
    assert bad.status_code == 400


# ------------------------------------------------------------------ E4 evaluation
def test_version_aware_matching_beats_name_only_baseline() -> None:
    result = evaluate_dependencies(ROOT / "corpus" / "deps")
    aware, naive = result["version_aware"], result["name_only_baseline"]
    assert aware["pairs"] > 1000
    assert aware["false_linkage_rate"] == 0.0 and aware["fn"] == 0
    assert naive["false_linkage_rate"] > 0.3
    assert aware["mcc"] > (naive["mcc"] or 0)


def test_online_path_uses_querybatch_and_non_crypto_component_is_kn020(tmp_path: Path) -> None:
    """Fake OSV service: retrieval is remote, applicability is still decided locally."""
    record = {"id": "GHSA-test-0000-0001", "aliases": ["CVE-2099-0001"], "summary": "XSS",
              "database_specific": {"cwe_ids": ["CWE-79"], "severity": "MODERATE"},
              "affected": [{"package": {"ecosystem": "PyPI", "name": "webthing"},
                            "ranges": [{"type": "ECOSYSTEM",
                                        "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}]}
    calls: list[str] = []

    def fake(url: str, body: bytes | None) -> bytes:
        calls.append(url.rsplit("/", 1)[-1])
        if url.endswith("/querybatch"):
            queries = json.loads(body or b"{}")["queries"]
            return json.dumps({"results": [{"vulns": [{"id": record["id"]}]}
                                           for _ in queries]}).encode()
        if url.endswith(record["id"]):
            return json.dumps(record).encode()
        if "kev" in url:
            return json.dumps({"catalogVersion": "test", "vulnerabilities": []}).encode()
        raise AssertionError(url)

    vulns = VulnStore(tmp_path / "cache", fetch=fake, offline=False)
    service = DependencyScanService(replace(_settings(tmp_path), offline=False), None, vulns=vulns)
    result = service.scan_uploads([("requirements.txt", b"webthing==1.5\nwebthing2==3.0\n")])
    (finding,) = result.findings
    assert finding.rule_id == "KN020" and finding.severity == "medium"
    assert finding.evidence["recommended_version"] == "2.0"
    assert "querybatch" in calls and record["id"] in calls
    assert result.info["assessment_counts"]["applicable"] == 1  # webthing2 is another package


def test_online_scan_refreshes_old_advisories_and_kev(tmp_path: Path) -> None:
    """A cache must not hide an advisory, a changed range or a KEV entry published later."""
    state = {"ids": [], "kev": [], "modified": "2026-01-01T00:00:00Z", "fixed": "1.0", "fail": False}

    def fake(url: str, body: bytes | None) -> bytes:
        if url.endswith("/querybatch"):
            return json.dumps({"results": [{"vulns": [
                {"id": i, "modified": state["modified"]} for i in state["ids"]]}]}).encode()
        if "kev" in url:
            return json.dumps({"vulnerabilities": [{"cveID": c} for c in state["kev"]]}).encode()
        if state["fail"]:
            raise OSError("down")
        return json.dumps({"id": "GHSA-test-0000-0003", "aliases": ["CVE-2099-0003"],
                           "modified": state["modified"], "affected": [
            {"package": {"ecosystem": "PyPI", "name": "webthing"}, "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"},
                                                 {"fixed": state["fixed"]}]}]}]}).encode()

    def scan():
        vulns = VulnStore(tmp_path / "cache", fetch=fake, seeds=(SNAPSHOT,))
        service = DependencyScanService(replace(_settings(tmp_path), offline=False), None, vulns)
        return service.scan_uploads([("requirements.txt", b"webthing==1.5\n")])

    def age() -> None:
        path = tmp_path / "cache" / "query-index.json"
        index = json.loads(path.read_text())
        for entry in index.values():
            entry["retrieved_at"] = "2020-01-01T00:00:00+00:00"
        path.write_text(json.dumps(index))
        kev = tmp_path / "cache" / "kev.json"
        doc = json.loads(kev.read_text())
        doc["provenance"]["retrieved_at"] = "2020-01-01T00:00:00+00:00"
        kev.write_text(json.dumps(doc))

    assert scan().findings == []
    state["ids"] = ["GHSA-test-0000-0003"]
    assert scan().findings == []  # still within a day
    age()
    assert scan().findings == []  # published, but 1.5 is outside its range
    age()
    state |= {"modified": "2026-02-01T00:00:00Z", "fixed": "2.0", "kev": ["CVE-2099-0003"]}
    finding = scan().findings[0]
    assert "CISA_KEV_KNOWN_EXPLOITED" in finding.evidence["reason_codes"]
    age()
    state |= {"modified": "2026-03-01T00:00:00Z", "fail": True}
    assert "không tải được" in scan().info["online_error"]


def test_cached_advisories_never_store_private_key_blocks(tmp_path: Path) -> None:
    pem = "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----"
    record = {"id": "GHSA-test-0000-0002", "details": f"PoC:\n{pem}\nend", "affected": []}
    vulns = VulnStore(tmp_path, fetch=lambda url, body: json.dumps(record).encode())
    stored = vulns.record("GHSA-test-0000-0002")
    assert "PRIVATE KEY-----" not in json.dumps(stored)
    assert stored["provenance"]["redacted"]
    assert not any("PRIVATE KEY-----" in p.read_text(encoding="utf-8")
                   for p in SNAPSHOT.rglob("*.json"))


def test_partial_coverage_is_reported_and_blocks_pass(tmp_path: Path) -> None:
    """Zero findings over a partly checked SBOM must read CONDITIONAL, never PASS."""
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"name": "rsa", "purl": "pkg:pypi/rsa@4.9"},
        {"name": "not-in-snapshot", "purl": "pkg:pypi/kng-not-in-snapshot@1.0.0"},
        {"name": "vendored-blob", "version": "7"},
    ]}
    store = EvidenceStore(tmp_path / "db.sqlite")
    result = _service(tmp_path, store).scan_uploads(
        [("bom.json", json.dumps(bom).encode())])
    assert result.findings == []
    cov = result.info["coverage"]
    assert (cov["declared"], cov["checked"], cov["unchecked"], cov["without_purl"]) == (3, 1, 1, 1)
    assert cov["status"] == "partial" and cov["checked_ratio"] == round(1 / 3, 4)
    assert result.info["components_without_purl"] == ["vendored-blob"]
    assert result.summary.status == "completed_with_warnings"
    report = build_report(store, result.summary.scan_id, _settings(tmp_path))
    gate = report["release_gate"]
    assert gate["decision"] == "CONDITIONAL"
    assert any("Độ phủ inventory 1/3" in reason for reason in gate["reasons"])
    assert report["dependencies"]["coverage"]["status"] == "partial"
    assert any("vendored-blob" in item for item in report["limitations"])
    html = render_html(report)
    assert "Độ phủ inventory: 1/3" in html and "kng-not-in-snapshot" in html


def test_spdx_package_without_purl_is_counted_not_dropped() -> None:
    doc = {"spdxVersion": "SPDX-2.3", "packages": [
        {"SPDXID": "SPDXRef-root", "name": "app"},
        {"SPDXID": "SPDXRef-rsa", "name": "rsa", "externalRefs": [
            {"referenceType": "purl", "referenceLocator": "pkg:pypi/rsa@4.9"}]},
    ]}
    skipped: list[str] = []
    found, fmt = parse_inventory("sbom.spdx.json", json.dumps(doc).encode(), skipped)
    assert fmt == "spdx" and [c.name for c in found] == ["rsa"] and skipped == ["app"]
