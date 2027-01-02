"""P0-REAL-05: API token when the server is reachable beyond loopback."""

from __future__ import annotations

import pytest

from keynonce_guard.auth import TokenError, is_loopback, require_token_for_host, validate_token

TOKEN = "t0k3n-for-tests-only-0123456789"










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


