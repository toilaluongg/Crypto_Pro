"""Scope-guarded live probe and configuration scan (P0-REAL-01).

All targets are loopback servers started by the test itself; nothing leaves the machine.
"""

from __future__ import annotations

import io
import sys
import zipfile
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent))

from probe_servers import SshServer, TlsServer

from keynonce_guard.app import create_app
from keynonce_guard.capture.reader import read_packets
from keynonce_guard.config import Settings
from keynonce_guard.config_scan import ConfigRejected, ConfigScanService
from keynonce_guard.probe.scope import ScopeError, parse_scope
from keynonce_guard.probe.service import ProbeDenied, ProbeService
from keynonce_guard.report import build_report, render_html
from keynonce_guard.storage import EvidenceStore

ROOT = Path(__file__).parents[1]
FUTURE = "2099-01-01T00:00:00Z"


def settings(tmp_path: Path, **extra) -> Settings:
    return replace(Settings.from_env(), db_path=tmp_path / "db.sqlite", ai_enabled=False, **extra)


def scope_text(port: int, protocols: str = "[tls]", expires: str = FUTURE,
               extra: str = "") -> str:
    return (f"name: test-scope\nauthorized_by: pytest owner\nexpires_at: {expires}\n"
            f"rate_limit_per_second: 20\n{extra}targets:\n  - host: 127.0.0.1\n"
            f"    ports: [{port}]\n    protocols: {protocols}\n")


@pytest.fixture(scope="module")
def weak_tls():
    with TlsServer(weak=True) as server:
        yield server


@pytest.fixture(scope="module")
def strong_tls():
    with TlsServer(weak=False) as server:
        yield server


@pytest.fixture(scope="module")
def terrapin_ssh():
    with SshServer("SSH-2.0-OpenSSH_9.3", "curve25519-sha256",
                   "ssh-ed25519", "chacha20-poly1305@openssh.com", "hmac-sha2-256") as server:
        yield server


@pytest.fixture(scope="module")
def weak_ssh():
    with SshServer("SSH-2.0-OpenSSH_7.4",
                   "diffie-hellman-group1-sha1,diffie-hellman-group14-sha1",
                   "ssh-rsa,ssh-dss", "aes128-cbc,3des-cbc", "hmac-md5,hmac-sha1") as server:
        yield server


# ---------------------------------------------------------------- scope guard
@pytest.mark.parametrize("text, message", [
    ("name: x\nexpires_at: 2099-01-01\ntargets: [{host: a, ports: [1]}]", "authorized_by"),
    ("name: x\nauthorized_by: y\ntargets: [{host: a, ports: [1]}]", "expires_at"),
    ("name: x\nauthorized_by: y\nexpires_at: 2099-01-01\ntargets: []", "targets"),
    ("name: x\nauthorized_by: y\nexpires_at: 2099-01-01\ntargets: [{host: '*.corp', ports: [1]}]",
     "wildcard"),
    ("name: x\nauthorized_by: y\nexpires_at: 2099-01-01\ntargets: [{host: 10.0.0.0/8, ports: [1]}]",
     "CIDR"),
    ("name: x\nauthorized_by: y\nexpires_at: 2099-01-01\ntargets: [{host: a, ports: [70000]}]",
     "port"),
    ("- not a mapping", "mapping"),
])
def test_scope_rejects_unsafe_documents(text: str, message: str) -> None:
    with pytest.raises(ScopeError, match=message):
        parse_scope(text)


def test_scope_is_deny_by_default() -> None:
    scope = parse_scope(
        "name: s\nauthorized_by: owner\nexpires_at: 2099-01-01T00:00:00Z\ntargets:\n"
        "  - {host: app.staging.local, ports: [443], protocols: [tls]}\n"
        "  - {host: 10.1.2.0/30, ports: [22], protocols: [ssh]}\n")
    resolver = {"app.staging.local": "192.0.2.10", "evil.example": "10.1.2.1",
                "10.1.2.1": "10.1.2.1", "10.1.2.9": "10.1.2.9"}.__getitem__
    assert scope.check("app.staging.local", 443, "tls", resolver=resolver).allowed
    assert scope.check("APP.staging.local.", 443, "tls", resolver=resolver).address == "192.0.2.10"
    assert not scope.check("app.staging.local", 22, "tls", resolver=resolver).allowed
    assert not scope.check("app.staging.local", 443, "ssh", resolver=resolver).allowed
    assert scope.check("10.1.2.1", 22, "ssh", resolver=resolver).allowed
    assert not scope.check("10.1.2.9", 22, "ssh", resolver=resolver).allowed
    # a name is authorized only by exact match or by resolving inside a listed network
    assert scope.check("evil.example", 22, "ssh", resolver=resolver).reason == \
        "address_in_listed_network"
    assert scope.check("evil.example", 443, "tls", resolver=resolver).reason == "not_in_scope"
    later = datetime(2100, 1, 1, tzinfo=UTC)
    assert scope.check("app.staging.local", 443, "tls", now=later,
                       resolver=resolver).reason == "scope_expired"


def test_expired_scope_is_refused_and_audited(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "db.sqlite")
    past = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    with pytest.raises(ProbeDenied, match="expired"):
        ProbeService(settings(tmp_path), store).run(parse_scope(scope_text(9, expires=past)))
    assert store.list_audit()[0]["decision"] == "deny"


def test_out_of_scope_target_gets_no_connection(tmp_path: Path, strong_tls) -> None:
    store = EvidenceStore(tmp_path / "db.sqlite")
    scope = parse_scope(scope_text(strong_tls.port + 1))
    result = ProbeService(settings(tmp_path), store).run(scope, [("127.0.0.1", strong_tls.port)])
    assert result.capture is None
    assert result.targets[0].decision == "deny"
    assert result.targets[0].reason == "not_in_scope"
    assert {row["decision"] for row in store.list_audit()} == {"deny"}


def test_connection_budget_stops_probing(tmp_path: Path, weak_tls) -> None:
    scope = parse_scope(scope_text(weak_tls.port, extra="max_connections: 3\n"))
    result = ProbeService(settings(tmp_path), None).run(scope)
    assert result.targets[-1].decision == "stopped"
    assert len(result.targets[0].results) <= 3


# ---------------------------------------------------------------- live TLS / SSH
def test_weak_tls_endpoint_findings(tmp_path: Path, weak_tls) -> None:
    store = EvidenceStore(tmp_path / "db.sqlite")
    result = ProbeService(settings(tmp_path), store).run(parse_scope(scope_text(weak_tls.port)))
    accepted = {r["variant"] for r in result.targets[0].results if r["accepted"]}
    assert {"legacy-tls1.0", "static-rsa-kx", "weak-cipher-null-anon"} <= accepted
    assert "legacy-ssl3" not in accepted
    reasons = {code for f in result.capture.findings for code in f.evidence["reason_codes"]}
    assert {"TLS_VERSION_BELOW_1_2", "NO_FORWARD_SECRECY_RSA_KEY_TRANSPORT",
            "ANONYMOUS_KEY_EXCHANGE_NO_SERVER_AUTHENTICATION", "CERT_RSA_KEY_BELOW_2048",
            "CERT_EXPIRED_AT_CAPTURE_TIME"} <= reasons
    assert all(f.status == "dynamic_confirmed" for f in result.capture.findings
               if f.rule_id == "KN010")
    # the probe evidence is a real pcapng that the capture reader can parse again
    data = next(iter(result.captures.values()))
    from keynonce_guard.capture.ingest import CaptureFile
    from keynonce_guard.capture.reader import ReadStats
    segments, _ = read_packets(CaptureFile("p.pcapng", data), 100_000, ReadStats())
    assert segments
    decisions = [row["decision"] for row in store.list_audit()]
    assert "allow" in decisions and "done" in decisions
    report = build_report(store, result.capture.summary.scan_id, settings(tmp_path))
    assert report["scan"]["kind"] == "probe"
    assert report["probe"]["scope"]["authorized_by"] == "pytest owner"
    assert report["release_gate"]["decision"] == "FAIL"
    assert "Probe endpoint" in render_html(report)


def test_hardened_tls_endpoint_has_no_findings(tmp_path: Path, strong_tls) -> None:
    result = ProbeService(settings(tmp_path), None).run(parse_scope(scope_text(strong_tls.port)))
    results = {r["variant"]: r for r in result.targets[0].results}
    assert results["tls-default"]["version"] == "TLS 1.3"
    assert not any(r["accepted"] for name, r in results.items()
                   if name.startswith(("legacy", "weak", "static")))
    assert result.capture.findings == []
    # TLS 1.3 certificate is encrypted; the in-memory key log lets the analyzer read it
    assert result.capture.stats.tls_decrypted >= 1


def test_ssh_endpoint_banner_kexinit_and_cve(tmp_path: Path, weak_ssh) -> None:
    store = EvidenceStore(tmp_path / "db.sqlite")
    scope = parse_scope(scope_text(weak_ssh.port, "[tls, ssh]"))
    result = ProbeService(settings(tmp_path), store).run(scope)
    assert result.targets[0].protocol == "ssh"
    assert result.targets[0].results[0]["banner"] == "SSH-2.0-OpenSSH_7.4"
    reasons = {code for f in result.capture.findings for code in f.evidence["reason_codes"]}
    assert {"SSH_NEGOTIATED_KEX_DH_SHA1", "SSH_NEGOTIATED_CIPHER_CBC_MODE"} <= reasons
    report = build_report(store, result.capture.summary.scan_id, settings(tmp_path))
    cves = {c["id"] for f in report["findings"] for c in f["enrichment"]["candidate_cves"]}
    assert "CVE-2008-5161" in cves  # CBC weakness class candidate, not a version claim


def test_ssh_terrapin_exposure_matches_cve_by_banner_version(tmp_path: Path,
                                                             terrapin_ssh) -> None:
    store = EvidenceStore(tmp_path / "db.sqlite")
    scope = parse_scope(scope_text(terrapin_ssh.port, "[ssh]"))
    result = ProbeService(settings(tmp_path), store).run(scope)
    [finding] = result.capture.findings
    assert "SSH_PREFIX_TRUNCATION_EXPOSURE_NO_STRICT_KEX" in finding.evidence["reason_codes"]
    assert finding.status == "needs_review"
    report = build_report(store, result.capture.summary.scan_id, settings(tmp_path))
    matches = {(c["id"], c["match"]) for c in report["findings"][0]["enrichment"]["candidate_cves"]}
    assert ("CVE-2023-48795", "version_in_affected_range") in matches


# ---------------------------------------------------------------- config scan
def test_config_scan_weak_vs_hardened(tmp_path: Path) -> None:
    service = ConfigScanService(settings(tmp_path), EvidenceStore(tmp_path / "db.sqlite"))
    weak = service.scan_uploads([(p.name, p.read_bytes())
                                 for p in sorted((ROOT / "examples/configs/weak").iterdir())])
    by_file = {f.location.path: f for f in weak.findings}
    assert set(by_file) == {"nginx.conf", "ssl.conf", "sshd_config"}
    assert "CONFIG_ALLOWS_TLS1_0" in by_file["ssl.conf"].evidence["reason_codes"]  # "all -SSLv3"
    assert "CONFIG_ALLOWS_KEX_DH_GROUP1_1024_SHA1" in by_file["sshd_config"].evidence[
        "reason_codes"]
    assert all(f.status == "static_suspicion" for f in weak.findings)
    hardened = service.scan_uploads([(p.name, p.read_bytes()) for p in
                                     sorted((ROOT / "examples/configs/hardened").iterdir())])
    assert hardened.findings == []
    assert hardened.recognized == {"nginx.conf": ["nginx"], "ssl.conf": ["apache"],
                                   "sshd_config": ["openssh"]}


def test_config_scan_exclusions_and_modifiers(tmp_path: Path) -> None:
    from keynonce_guard.config_scan import scan_text

    hits, _ = scan_text("sshd_config", "Ciphers -3des-cbc\nMACs ^hmac-md5\n"
                                       "KexAlgorithms +diffie-hellman-group1-sha1\n")
    assert {h.reason for h in hits} == {"CONFIG_ALLOWS_MAC_HMAC_MD5",
                                        "CONFIG_ALLOWS_KEX_DH_GROUP1_1024_SHA1"}
    hits, _ = scan_text("site.conf", "ssl_ciphers ECDHE+AESGCM:!RC4:!3DES:-aNULL;\n")
    assert hits == []
    hits, kinds = scan_text("openssl.cnf", "MinProtocol = TLSv1.1\nCipherString=DEFAULT@SECLEVEL=0")
    assert kinds == ["openssl"]
    assert {h.reason for h in hits} == {"CONFIG_ALLOWS_TLS1_1", "CONFIG_OPENSSL_SECLEVEL_0"}


def test_config_scan_rejects_unsafe_zip(tmp_path: Path) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("../etc/sshd_config", "Ciphers 3des-cbc")
    with pytest.raises((ConfigRejected, ValueError)):
        ConfigScanService(settings(tmp_path), None).scan_uploads([("c.zip", buffer.getvalue())])


# ---------------------------------------------------------------- API
def test_api_probe_requires_server_side_scope(tmp_path: Path, weak_ssh) -> None:
    client = TestClient(create_app(settings(tmp_path)))
    assert client.post("/api/v1/probe", json={}).status_code == 403
    assert client.get("/api/v1/probe/scope").status_code == 403
    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text(scope_text(weak_ssh.port, "[ssh]"))
    client = TestClient(create_app(settings(tmp_path, scope_file=scope_file)))
    assert client.get("/api/v1/probe/scope").json()["authorized_by"] == "pytest owner"
    denied = client.post("/api/v1/probe", json={"targets": ["127.0.0.1:1"]}).json()
    assert denied["targets"][0]["decision"] == "deny" and denied["scan_id"] is None
    response = client.post("/api/v1/probe", json={})
    assert response.status_code == 201
    body = response.json()
    assert body["scan_id"].startswith("PS-") and body["findings"]
    report = client.get(f"/api/v1/scans/{body['scan_id']}/report?format=html")
    assert "Probe endpoint" in report.text
    assert client.get("/api/v1/audit").json()[0]["action"] == "probe"


def test_api_config_scan(tmp_path: Path) -> None:
    client = TestClient(create_app(settings(tmp_path)))
    files = [("files", (p.name, p.read_bytes())) for p in
             sorted((ROOT / "examples/configs/weak").iterdir())]
    response = client.post("/api/v1/config/scans", files=files)
    assert response.status_code == 201
    scan_id = response.json()["summary"]["scan_id"]
    report = client.get(f"/api/v1/scans/{scan_id}/report").json()
    assert report["scan"]["kind"] == "config"
    assert report["release_gate"]["decision"] == "CONDITIONAL"  # config alone is not proof
