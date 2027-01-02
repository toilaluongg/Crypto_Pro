"""KN037: keys and passwords inside a URL, URLs that only look like it, and no leak into evidence."""

from __future__ import annotations

import base64
from datetime import UTC, datetime

import pytest
from test_capture import settings

from keynonce_guard.capture.service import CaptureScanService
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


