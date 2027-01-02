"""API token for deployments reachable beyond the local machine.

A token shared by the operator gates every ``/api/`` call. It is not a user identity: the
``reviewer`` field of a sign-off is still what the person types. Per-person accounts are out of
scope and documented as such.
"""

from __future__ import annotations

import hmac
import ipaddress

COOKIE = "kng_session"
HEADER = "x-kng-token"
MIN_TOKEN_LENGTH = 16
OPEN_PATHS = {"/health", "/api/v1/session"}


class TokenError(ValueError):
    pass


def validate_token(token: str | None) -> str | None:
    if token is None or token == "":
        return None
    if len(token) < MIN_TOKEN_LENGTH:
        raise TokenError(f"KNG_API_TOKEN phải dài tối thiểu {MIN_TOKEN_LENGTH} ký tự")
    return token


def is_loopback(host: str) -> bool:
    if host in ("localhost", "localhost.localdomain"):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def require_token_for_host(host: str, token: str | None) -> None:
    """``serve`` refuses to bind beyond loopback without a token."""
    if not is_loopback(host) and not token:
        raise TokenError(f"Bind tới {host} cần KNG_API_TOKEN (≥ {MIN_TOKEN_LENGTH} ký tự). "
                         "Chỉ chạy không token trên 127.0.0.1.")


def presented_token(headers: dict[str, str], cookies: dict[str, str]) -> str | None:
    auth = headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return headers.get(HEADER) or cookies.get(COOKIE)


def token_matches(expected: str, presented: str | None) -> bool:
    return bool(presented) and hmac.compare_digest(expected.encode(), str(presented).encode())


def needs_token(path: str) -> bool:
    return path.startswith("/api/") and path not in OPEN_PATHS
