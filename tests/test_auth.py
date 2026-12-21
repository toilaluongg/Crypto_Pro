"""P0-REAL-05: API token when the server is reachable beyond loopback."""

from __future__ import annotations

import sys
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from keynonce_guard import cli
from keynonce_guard.app import create_app
from keynonce_guard.auth import TokenError, is_loopback, require_token_for_host, validate_token
from keynonce_guard.config import Settings

TOKEN = "t0k3n-for-tests-only-0123456789"


def _client(tmp_path: Path, token: str | None) -> TestClient:
    settings = replace(Settings.from_env(), db_path=tmp_path / "db.sqlite", ai_enabled=False,
                       api_token=token)
    return TestClient(create_app(settings))


def test_without_token_the_local_api_stays_open(tmp_path: Path) -> None:
    client = _client(tmp_path, None)
    assert client.get("/api/v1/scans").status_code == 200
    assert client.post("/api/v1/session", json={"token": "x"}).json() == {"auth": "disabled"}


def test_token_gates_every_api_call_but_not_health_or_page(tmp_path: Path) -> None:
    client = _client(tmp_path, TOKEN)
    assert client.get("/health").status_code == 200
    assert client.get("/").status_code == 200  # the page holds no data
    assert client.get("/api/v1/scans").status_code == 401
    assert client.get("/api/v1/scans", headers={"Authorization": "Bearer wrong-token-xxxxxxxx"}
                      ).status_code == 401
    assert client.get("/api/v1/scans", headers={"Authorization": f"Bearer {TOKEN}"}
                      ).status_code == 200
    assert client.get("/api/v1/scans", headers={"X-KNG-Token": TOKEN}).status_code == 200
    assert client.post("/api/v1/sbom/scans", files=[("files", ("r.txt", b"rsa==4.0\n"))]
                       ).status_code == 401


def test_browser_session_cookie(tmp_path: Path) -> None:
    client = _client(tmp_path, TOKEN)
    assert client.post("/api/v1/session", json={"token": "nope"}).status_code == 401
    response = client.post("/api/v1/session", json={"token": TOKEN})
    assert response.status_code == 200
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert client.get("/api/v1/scans").status_code == 200  # cookie now sent by the client


def test_token_rules_and_loopback_detection() -> None:
    assert validate_token(None) is None and validate_token("") is None
    with pytest.raises(TokenError):
        validate_token("short")
    assert all(is_loopback(h) for h in ("127.0.0.1", "127.8.0.1", "::1", "[::1]", "localhost"))
    assert not any(is_loopback(h) for h in ("0.0.0.0", "10.0.0.5", "example.org", "::"))
    require_token_for_host("127.0.0.1", None)
    require_token_for_host("0.0.0.0", TOKEN)
    with pytest.raises(TokenError):
        require_token_for_host("0.0.0.0", None)


def test_serve_refuses_public_bind_without_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KNG_API_TOKEN", raising=False)
    monkeypatch.setattr(sys, "argv", ["keynonce-guard", "serve", "--host", "0.0.0.0"])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert "KNG_API_TOKEN" in str(exc.value.code)
