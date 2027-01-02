"""What the name of a variable or a method promises about its value."""

from __future__ import annotations

import re
from functools import lru_cache

SECRET_LAST = {"token", "password", "passwd", "passphrase", "secret", "otp", "passcode", "csrf",
               "salt", "nonce", "apikey", "pwd", "totp", "verifier",
               "dek", "kek", "cek"}
SECRET_PAIRS = {("api", "key"), ("session", "id"), ("session", "key"), ("secret", "key"),
                ("private", "key"), ("encryption", "key"), ("reset", "code"), ("otp", "code"),
                ("verification", "code"), ("verify", "code"), ("auth", "code"), ("access", "key"),
                ("master", "key"), ("vault", "key"), ("signing", "key"), ("aes", "key"),
                ("aead", "key"), ("recovery", "code"), ("bootstrap", "code"), ("pairing", "code"),
                ("login", "code"), ("backup", "code"), ("temp", "password")}
NOT_SECRET = {"cancel", "cache", "syntax", "last", "next", "prev", "current", "design", "css",
              "lexer", "parser", "sync", "page", "continuation", "count", "mention", "line"}
ASKS = {"verify", "check", "validate", "is", "has", "compare"}  # verifyTotp() answers, it makes none


@lru_cache(maxsize=20_000)
def words(name: str) -> tuple[str, ...]:
    spaced = re.sub(r"([a-z0-9])([A-Z])|([A-Z])([A-Z][a-z])", r"\1\3 \2\4", name)
    return tuple(w.lower() for w in re.split(r"[^A-Za-z0-9]+", spaced) if w)


def meaning(name: str) -> tuple[str, ...]:
    """The words of a name without the ones that say what kind of variable it is."""
    parts = words(name)
    while len(parts) > 1 and parts[-1] in ("value", "string", "str", "hex", "base64", "bytes",
                                           "default", "fallback"):
        parts = parts[:-1]
    return parts


@lru_cache(maxsize=20_000)
def secret_name(name: str) -> str:
    """The kind of secret that a name promises, or ''. `resetToken` yes, `tokenCount` no."""
    parts = meaning(name)
    if not parts or set(parts) & NOT_SECRET or parts[0] in ASKS:
        return ""
    if parts[-1] in SECRET_LAST:
        return parts[-1]
    return " ".join(parts[-2:]) if tuple(parts[-2:]) in SECRET_PAIRS else ""


ENCRYPTS = re.compile(r"createCipher|\bencrypt|createHmac|secretbox|subtle\."
                      r"|['\"](?:node:)?crypto['\"]")
MAKES = {"generate", "gen", "create", "make", "new", "random", "derive", "get", "load", "ensure"}
NOT_A_KEY = {"public", "cache", "zero", "empty", "blank", "null", "dummy", "fake", "mock", "test",
             "placeholder", "alloc", "wipe", "clear", "sort", "primary", "foreign", "idempotency"}


def key_name(name: str, source: str = "") -> bool:
    """`encryptionKey`, `master.key`, and `generateKey` in a file that encrypts."""
    parts = tuple(p for p in words(name) if p not in (
        "hex", "base64", "bytes", "buffer", "sync", "path", "file", "pem"))
    if not parts or set(parts) & NOT_A_KEY:
        return False
    if parts[-1] in ("dek", "kek", "cek") or parts[-1] == "key" and secret_name("_".join(parts)):
        return True
    return parts[-1] in ("key", "secret") and parts[0] in MAKES and ENCRYPTS.search(source) is not None
