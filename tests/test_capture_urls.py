"""KN037: keys and passwords inside a URL, URLs that only look like it, and no leak into evidence."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from urllib.parse import quote

import pytest
from cryptography.fernet import Fernet
from test_capture import settings

from keynonce_guard.capture.service import CaptureScanService
from keynonce_guard.storage import EvidenceStore
from lab.securevault.net import Capture, TcpConnection


def capture(*flows: tuple[int, bytes]) -> bytes:
    out = Capture(datetime(2026, 12, 1, 9, 0, tzinfo=UTC))
    for index, (port, data) in enumerate(flows):
        conn = TcpConnection(out, "10.9.0.1", 40101 + index, "10.9.0.2", port, 11 + index)
        conn.send("c", data)
        conn.close()
    return out.write()


def get(target: str) -> bytes:
    return f"GET {target} HTTP/1.1\r\nHost: x\r\n\r\n".encode()


def scan(tmp_path, *flows, store=None):
    result = CaptureScanService(settings(tmp_path), store).scan_uploads(
        [("a.pcapng", capture(*flows))])
    return result.findings


def test_key_in_the_url_is_proven_with_the_captured_token(tmp_path) -> None:
    key = Fernet.generate_key()
    token = Fernet(key).encrypt(b"lab password")
    redis = b"*3\r\n$3\r\nSET\r\n$1\r\na\r\n$%d\r\n%s\r\n" % (len(token), token)
    store = EvidenceStore(tmp_path / "db.sqlite")
    link = "/note" + "0f" * 16 + "~" + quote(key.decode())
    form = (f"POST {link} HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded"
            "\r\nContent-Length: 17\r\n\r\npassword=hunter22").encode()
    found = scan(tmp_path, (8000, get(link)), (8000, form), (6379, redis), store=store)
    finding = next(f for f in found if f.rule_id == "KN037")
    assert finding.status == "dynamic_confirmed"
    assert finding.evidence["reason_codes"] == ["KEY_IN_URL_OPENS_CAPTURED_DATA"]
    assert finding.evidence["occurrence_count"] == 2
    # other findings on the same URL must not carry the key either
    assert {f.rule_id for f in found} == {"KN018", "KN037"}
    text = json.dumps([f.model_dump(mode="json") for f in found]).encode()
    for blob in (text, (tmp_path / "db.sqlite").read_bytes()):
        assert key.rstrip(b"=") not in blob and b"hunter22" not in blob
    assert b"{secret}" in text


def test_key_shaped_value_without_proof_needs_review(tmp_path) -> None:
    link = "/share/" + Fernet.generate_key().decode()
    other = Fernet(Fernet.generate_key()).encrypt(b"x")
    found = scan(tmp_path, (8000, get(link)), (6379, other))
    assert [(f.rule_id, f.status) for f in found] == [("KN037", "needs_review")]


@pytest.mark.parametrize(("target", "expected"), [
    ("/login?user=a&password=hunter22", "SECRET_FIELD_IN_URL_QUERY"),
    ("/v1/items?api_key=CanaryApiKey1234", "API_KEY_IN_URL_QUERY")])
def test_secret_field_in_the_query(tmp_path, target: str, expected: str) -> None:
    finding = next(f for f in scan(tmp_path, (8000, get(target))) if f.rule_id == "KN037")
    assert finding.evidence["reason_codes"] == [expected]


@pytest.mark.parametrize("target", [
    "/v2/app/blobs/sha256:" + "a1b2c3d4" * 8,                       # content digest
    "/items/9b2f0c1e-6d1a-4b52-9a57-3f0f6f1f2a11",                   # UUID
    "/static/" + base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=") + ".js",
    "/search?q=password&page=2&key=name",
    "/blog/how-to-choose-a-good-password-for-your-new-laptop",
    "/files/" + "A" * 43,
    "/commit/" + "0123456789abcdef0123456789abcdef01234567",
])
def test_ordinary_urls_are_silent(tmp_path, target: str) -> None:
    assert scan(tmp_path, (8000, get(target))) == []


def request(header: str = "", body: str = "") -> bytes:
    kind = f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n" if body else ""
    return f"POST /v1/x HTTP/1.1\r\nHost: x\r\n{header}{kind}\r\n{body}".encode()


@pytest.mark.parametrize(("data", "field"), [
    (request("X-Vault-Token: hvs.CanaryCanaryCanary\r\n"), "xvaulttoken"),
    (request("X-Auth-Token: gAAAAACanaryCanary\r\n"), "xauthtoken"),
    (request("PRIVATE-TOKEN: glpat-CanaryCanary\r\n"), "privatetoken"),
    (request("Api-Key: CanaryCanary\r\n"), "apikey"),
    (request(body='{"role_id": "5e1b7c", "secret_id": "CanaryCanary"}'), "secretid"),
    (request(body='{"payload": "Canary", "payload_content_type": "text/plain"}'), "payload"),
])
def test_credentials_outside_the_authorization_header(tmp_path, data, field) -> None:
    findings = scan(tmp_path, (8200, data))
    assert [f.rule_id for f in findings] == ["KN018"]
    assert [o["field"] for o in findings[0].evidence["occurrences"]] == [field]
    assert "Canary" not in json.dumps(findings[0].model_dump(mode="json"))


@pytest.mark.parametrize("data", [
    request("X-CSRF-Token: 9d1c7f5e2b3a4c6d\r\n"),
    request("X-Continuation-Token: 9d1c7f5e2b3a4c6d\r\n"),
    request("X-Token: YiUJ5OMwTo3jFFQL; OcWmcw==\r\n"),  # a parameter list, not a token
    request("X-Vault-Request: true\r\nX-Request-Id: 9d1c7f5e2b3a4c6d\r\n"),
    request(body='{"SecretId": "prod/database", "ClientToken": "9d1c7f5e2b3a4c6d"}'),
    request(body='{"payload": "an ordinary event"}'),
])
def test_harmless_tokens_and_names_are_silent(tmp_path, data) -> None:
    assert scan(tmp_path, (8200, data)) == []


def test_key_handed_to_a_key_manager_in_cleartext(tmp_path) -> None:
    key = base64.b64encode(bytes(range(32))).decode()
    body = {"payload": key, "payload_content_type": "application/octet-stream",
            "payload_content_encoding": "base64", "bit_length": 256}
    found = scan(tmp_path, (9311, request(body=json.dumps(body))))
    assert {f.rule_id for f in found} == {"KN009", "KN018"}
    body["bit_length"] = 128  # not the length of this value
    assert {f.rule_id for f in scan(tmp_path, (9311, request(body=json.dumps(body))))} == {"KN018"}
