"""Key lifecycle checks on AWS KMS / GCP KMS / Azure Key Vault exports and a native inventory."""
from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from keynonce_guard.app import create_app
from keynonce_guard.bundle import route
from keynonce_guard.config import Settings
from keynonce_guard.keylifecycle import (
    KeyInventoryRejected,
    KeyLifecycleService,
    Policy,
    evaluate,
    parse_inventory,
)
from keynonce_guard.report import build_report, render_html
from keynonce_guard.storage import EvidenceStore

ROOT = Path(__file__).parents[1]
EXAMPLES = ROOT / "examples" / "keys"
NOW = datetime(2026, 12, 21, tzinfo=UTC)

EXPECTED = {
    ("aws-kms.json", 1): [],
    ("aws-kms.json", 2): ["missing_owner", "no_rotation_or_expiry"],
    ("aws-kms.json", 3): [],  # AWS-managed key: provider owns rotation
    ("azure-keyvault.json", 1): ["expired_but_enabled"],
    ("azure-keyvault.json", 2): ["rotation_overdue"],
    ("gcp-kms.json", 1): [],
    ("gcp-kms.json", 2): ["missing_owner", "rotation_period_exceeds_policy", "rotation_overdue"],
    ("inventory.yaml", 1): [],
    ("inventory.yaml", 2): ["missing_owner", "multi_purpose", "no_rotation_or_expiry"],
    ("inventory.yaml", 3): ["revoked_but_enabled"],
}


def _settings(tmp_path: Path) -> Settings:
    return replace(Settings.from_env(), db_path=tmp_path / "db.sqlite", ai_enabled=False)


def _items() -> list[tuple[str, bytes]]:
    return [(p.name, p.read_bytes()) for p in sorted(EXAMPLES.iterdir())]


def test_every_example_key_gets_the_expected_reasons() -> None:
    seen = {}
    for name, data in _items():
        for record in parse_inventory(name, data):
            seen[(name, record.entry)] = evaluate(record, NOW, Policy())
    assert seen == EXPECTED


def test_sources_are_normalised() -> None:
    by_source = {}
    for name, data in _items():
        for record in parse_inventory(name, data):
            by_source.setdefault(record.source, []).append(record)
    assert set(by_source) == {"aws-kms", "gcp-kms", "azure-keyvault", "native-inventory"}
    gcp = by_source["gcp-kms"][0]
    assert gcp.rotation_period_days == 90 and gcp.owner == "data-platform"
    azure = by_source["azure-keyvault"][1]
    assert azure.rotation_period_days == 90 and azure.purposes == ["encrypt"]
    aws = by_source["aws-kms"][1]
    assert aws.created == datetime(2024, 1, 10, 8, 0, tzinfo=UTC)  # epoch seconds input


def test_policy_is_configurable() -> None:
    gcp = parse_inventory("g.json", (EXAMPLES / "gcp-kms.json").read_bytes())[1]
    assert "rotation_period_exceeds_policy" not in evaluate(gcp, NOW,
                                                             Policy(max_rotation_days=800))
    aws = parse_inventory("a.json", (EXAMPLES / "aws-kms.json").read_bytes())[1]
    assert "missing_owner" not in evaluate(aws, NOW, Policy(require_owner=False))


def test_disabled_keys_skip_date_checks_and_material_is_rejected() -> None:
    inventory = {"keys": [{"key_id": "k1", "owner": "o", "purpose": "encrypt",
                           "state": "disabled", "expires": "2020-01-01"}]}
    record = parse_inventory("i.json", json.dumps(inventory).encode())[0]
    assert evaluate(record, NOW, Policy()) == []
    leaked = {"keys": [{"key_id": "k2", "owner": "o", "key_material": "AAAA"}]}
    with pytest.raises(KeyInventoryRejected, match="key material"):
        parse_inventory("i.json", json.dumps(leaked).encode())
    jwk = [{"kid": "https://v.vault.azure.net/keys/x/1", "key": {
        "kid": "https://v.vault.azure.net/keys/x/1", "kty": "EC", "d": "secret-scalar"}}]
    with pytest.raises(KeyInventoryRejected):
        parse_inventory("az.json", json.dumps(jwk).encode())
    assert parse_inventory("cloudtrail.json", b'{"Records": []}') == []
    assert parse_inventory("bad.json", b"{not json") == []


def test_scan_persists_findings_and_report(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)
    store = EvidenceStore(cfg.db_path)
    result = KeyLifecycleService(cfg, store, now=NOW).scan_uploads(_items())
    assert result.summary.scan_id.startswith("KL-")
    assert result.inventory["key_count"] == 10 and result.summary.finding_count == 6
    severities = {f.evidence["key"]["key_id"]: f.severity.value for f in result.findings}
    assert severities["file:///etc/app/old-tls.key"] == "high"
    assert severities["https://demo-vault.vault.azure.net/keys/signing-key/0f3c"] == "high"
    assert all(f.status.value == "needs_review" for f in result.findings)
    report = build_report(store, result.summary.scan_id, cfg)
    assert report["scan"]["kind"] == "keys" and report["keys"]["key_count"] == 10
    assert report["integrity"]["verdict"] == "verified"
    html = render_html(report)
    assert "Vòng đời khóa" in html and "jwt-signing.pem" in html
    with pytest.raises(KeyInventoryRejected, match="Không nhận dạng"):
        KeyLifecycleService(cfg, store).scan_uploads([("x.json", b'{"Records": []}')])


def test_api_and_bundle_routing(tmp_path: Path) -> None:
    client = TestClient(create_app(_settings(tmp_path)))
    files = [("files", (name, data, "application/json")) for name, data in _items()]
    response = client.post("/api/v1/keys/scans", files=files)
    assert response.status_code == 201
    body = response.json()
    assert body["keys"]["key_count"] == 10 and body["findings"]
    bad = client.post("/api/v1/keys/scans",
                      files=[("files", ("x.json", b"{}", "application/json"))])
    assert bad.status_code == 400
    for name, data in _items():
        assert route(f"run1/{name}", data) == "keys"
    assert route("sbom.cdx.json", b'{"bomFormat": "CycloneDX", "components": []}') != "keys"
