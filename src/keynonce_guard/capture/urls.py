"""Keys and credentials that travel inside a URL (CWE-598).

A URL ends up in access logs, browser history and ``Referer`` headers, also behind TLS. Two levels:

* proven: a key-sized value from the path or query verifies the HMAC of a Fernet token seen in the
  same upload, so the URL holds the key of the captured data;
* by shape or by name only: a 32-byte base64url value in the path, or a query field that is named
  like a key or a password.

Raw values live in ``UrlSecrets`` until ``resolve`` has compared them; results hold fingerprints.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
from dataclasses import dataclass, replace
from urllib.parse import parse_qsl, unquote

from ..evidence import Fingerprinter
from .observations import CREDENTIAL_FIELDS, KEY_FIELDS, Context, ObservationSet, normalize

# 32 bytes in base64url: the form of Fernet.generate_key() and secrets.token_urlsafe(32).
KEY_SHAPED = re.compile(r"(?<![A-Za-z0-9_\-+=.])[A-Za-z0-9_\-]{43}(?![A-Za-z0-9_\-.])=?")
FERNET = re.compile(rb"gAAAAA[A-Za-z0-9_\-]{92,65536}={0,2}")
MAX_VALUES = 500
MAX_TOKENS = 1000


@dataclass(frozen=True)
class UrlSecret:
    ctx: Context
    kind: str  # key_proven | key_shaped | named_field
    field_name: str
    value_fp: str


def _key_bytes(text: str) -> bytes | None:
    try:
        raw = base64.urlsafe_b64decode(text.rstrip("=") + "=")
    except (binascii.Error, ValueError):
        return None
    mixed = all(re.search(p, text) for p in ("[a-z]", "[A-Z]", "[0-9]"))
    return raw if len(raw) == 32 and mixed and len(set(raw)) >= 20 else None


def redact_path(path: str) -> str:
    """The path as it may be stored: a key-shaped part is replaced, the rest stays readable."""
    text = unquote(path)
    clean = KEY_SHAPED.sub(lambda m: "{secret}" if _key_bytes(m.group(0)) else m.group(0), text)
    return clean if clean != text else path


class UrlSecrets:
    def __init__(self, fingerprinter: Fingerprinter) -> None:
        self.fp = fingerprinter
        self.values: dict[bytes, list[Context]] = {}
        self.named: list[UrlSecret] = []
        self.tokens: set[bytes] = set()

    def add_request(self, target: str, ctx: Context) -> None:
        path, _, query = target.partition("?")
        found = {m.group(0) for m in KEY_SHAPED.finditer(unquote(path))}
        for name, value in parse_qsl(query[:65536])[:200]:
            plain = normalize(name)
            raw = _key_bytes(value)
            if raw is not None:
                found.add(value)
            if (plain in CREDENTIAL_FIELDS and len(value) >= 4) or (
                    plain in KEY_FIELDS and raw is not None):
                self.named.append(UrlSecret(ctx, "named_field", plain,
                                            self.fp.fingerprint("source", value.encode())))
        for text in found:
            raw = _key_bytes(text)
            if raw is not None and (raw in self.values or len(self.values) < MAX_VALUES):
                self.values.setdefault(raw, []).append(ctx)

    def add_stream(self, data: bytes) -> None:
        for match in FERNET.finditer(data):
            if len(self.tokens) >= MAX_TOKENS:
                return
            self.tokens.add(match.group(0))

    def resolve(self, out: ObservationSet) -> None:
        signed = []
        for token in self.tokens:
            try:
                raw = base64.urlsafe_b64decode(token.rstrip(b"=") + b"=" * (-len(
                    token.rstrip(b"=")) % 4))
            except (binascii.Error, ValueError):
                continue
            signed.append((raw[:-32], raw[-32:]))
        named = {item.value_fp for item in self.named}
        for key, contexts in self.values.items():
            proven = any(hmac.compare_digest(hmac.digest(key[:16], body, hashlib.sha256), tag)
                         for body, tag in signed)
            fp = self.fp.fingerprint("key", key)
            for ctx in contexts:
                if proven or fp not in named:
                    out.url_secrets.append(UrlSecret(
                        ctx, "key_proven" if proven else "key_shaped", "url", fp))
        out.url_secrets += self.named
        self.values.clear()
        self.tokens.clear()


def stored_context(ctx: Context, fingerprinter: Fingerprinter) -> Context:
    """Same request, without the key in its path. Two different keys keep two endpoints apart."""
    clean = redact_path(ctx.path)
    return ctx if clean == ctx.path else replace(
        ctx, path=clean, path_id=fingerprinter.fingerprint("source", ctx.path.encode()))
