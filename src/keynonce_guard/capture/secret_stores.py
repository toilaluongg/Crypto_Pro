"""Secrets and keys that a secret store receives or returns over an unprotected channel.

A secret store names its values as its user likes, so a field name says nothing. The message format
does: each function below knows one API and picks out the stored value only. Names, versions, lists,
settings and ciphertext of the same API are left alone.

* HashiCorp Vault: KV version 1 and 2, cubbyhole, transit, and the tokens that it hands out.
* OpenStack Barbican: secret payloads, sent and read back.
* AWS Secrets Manager (``SecretString``), AWS KMS (``Plaintext``) and Kubernetes ``Secret`` objects.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from typing import Any

from .http import HttpMessage

VAULT_LOGICAL = {"request_id", "lease_id", "data"}  # in every answer of a Vault engine
VAULT_NOT_A_SECRET = ({"keys"}, {"subkeys", "metadata"},
                      {"cas_required", "max_versions", "delete_version_after"})
TRANSIT_ROUTE = re.compile(r"^[^/]+/(?:encrypt|decrypt|datakey|export)/")
BARBICAN_PAYLOAD = re.compile(r"^(?:/.*)?/v1/secrets/[0-9a-f-]{36}/payload/?$")
BARBICAN_SECRET = re.compile(r"^(?:/.*)?/v1/secrets/[0-9a-f-]{36}/?$")


@dataclass(frozen=True)
class StoredValue:
    """A raw value on its way to a fingerprint; never kept in a result."""

    side: str   # request | response
    store: str  # vault | barbican | aws-secrets-manager | kubernetes
    name: str   # which part of the API held it, never a name chosen by the user
    value: bytes = field(repr=False)
    key_length: int = 0       # bytes, when the API itself says that the value is a key
    token: bool = False       # a credential for the store, not a stored value


def _load(message: HttpMessage | None) -> dict[str, Any]:
    if message is None or message.body.lstrip()[:1] != b"{":
        return {}
    try:
        found = json.loads(message.body)
    except (ValueError, RecursionError):
        return {}
    return found if isinstance(found, dict) else {}


def _b64(text: object) -> bytes:
    try:
        return base64.b64decode(text, validate=True) if isinstance(text, str) else b""
    except (binascii.Error, ValueError):
        return b""


def _whole(data: dict[str, Any]) -> bytes:
    return json.dumps(data, sort_keys=True).encode()


def _filled(data: object) -> bool:
    return isinstance(data, dict) and any(v not in (None, "", [], {}) for v in data.values())


def _key_candidates(value: StoredValue) -> Iterator[bytes]:
    """The value itself, or the strings inside a KV entry, read as key bytes."""
    yield value.value
    if value.store != "vault" or value.value[:1] != b"{":
        return
    for text in json.loads(value.value).values():
        if isinstance(text, str) and 16 <= len(text) <= 1024:
            yield _b64(text)
            if len(text) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", text):
                yield bytes.fromhex(text)


def _kv_value(side: str, name: str, data: dict[str, Any]) -> StoredValue:
    # OpenStack's client (castellan) writes the key as hex next to its length in bits.
    text, bits = data.get("value"), data.get("bit_length")
    is_key = isinstance(text, str) and isinstance(bits, int) and bits > 0 \
        and len(text) * 4 == bits and re.fullmatch(r"[0-9a-f]+", text)
    return StoredValue(side, "vault", name, bytes.fromhex(text) if is_key else _whole(data),
                       bits // 8 if is_key else 0)


class SecretStores:
    """Finds stored values in HTTP exchanges.

    Two cases need the rest of the capture and are held back until ``pending``: a KV version 1
    write looks like any other JSON request until its path is known to belong to a KV engine, and
    a value without a declared type is only known to be a key when it equals one that an API of
    the same capture declared as a key (Barbican returns bare bytes and writes "opaque" to Vault).
    """

    def __init__(self) -> None:
        self.kv_mounts: set[tuple[str, str]] = set()   # server, path prefix
        self.held: list[tuple[str, str, Any, StoredValue]] = []
        self.keys: set[bytes] = set()
        self.untyped: list[tuple[Any, StoredValue]] = []

    def exchange(self, request: HttpMessage, response: HttpMessage | None,
                 server: str, ctx: Any) -> Iterator[StoredValue]:
        for value in self._values(request, response, server, ctx):
            if value.key_length:
                self.keys.add(value.value)
            if value.key_length or value.token:
                yield value
            else:
                self.untyped.append((ctx, value))

    def _values(self, request: HttpMessage, response: HttpMessage | None,
                 server: str, ctx: Any) -> Iterator[StoredValue]:
        path = (request.path or "").split("?", 1)[0]
        sent, received = _load(request), _load(response)
        status = response.status if response is not None and response.status else 0
        if "x-vault-token" in request.headers or VAULT_LOGICAL <= received.keys():
            yield from self._vault(request, path, sent, received, server, ctx)
        yield from _barbican(request, response, path, sent, status)
        target = request.headers.get("x-amz-target", "")
        for side, body in (("request", sent), ("response", received)):
            if target.startswith("secretsmanager."):
                for name in ("SecretString", "SecretBinary"):
                    if isinstance(body.get(name), str) and body[name]:
                        yield StoredValue(side, "aws-secrets-manager", name, body[name].encode())
            if target.startswith("TrentService.") and _b64(body.get("Plaintext")):
                raw = _b64(body["Plaintext"])
                yield StoredValue(side, "aws-kms", "Plaintext", raw,
                                  len(raw) if "GenerateDataKey" in target else 0)
            items = body.get("items") if body.get("kind") == "SecretList" else [body]
            for item in items if isinstance(items, list) else []:
                if not isinstance(item, dict) or "SecretList" != body.get("kind") \
                        and not (item.get("kind") == "Secret" and item.get("apiVersion") == "v1"):
                    continue
                for name in ("data", "stringData"):
                    if _filled(item.get(name)):
                        yield StoredValue(side, "kubernetes", f"Secret.{name}", _whole(item[name]))

    def _vault(self, request: HttpMessage, path: str, sent: dict, received: dict,
               server: str, ctx: Any) -> Iterator[StoredValue]:
        route = path.partition("/v1/")[2].strip("/")
        writes = request.method in ("POST", "PUT", "PATCH")
        engine, data = received.get("mount_type"), received.get("data")
        for part, name in (("auth", "client_token"), ("wrap_info", "token")):
            issued = received.get(part)
            if isinstance(issued, dict) and issued.get(name) and isinstance(issued[name], str):
                yield StoredValue("response", "vault", f"{part}.{name}", issued[name].encode(),
                                  token=True)
        if route.startswith(("sys/", "auth/", "identity/")):
            if route.startswith("sys/internal/ui/mounts/") and isinstance(data, dict) \
                    and data.get("type") == "kv" and isinstance(data.get("path"), str):
                self.kv_mounts.add((server, data["path"]))
            return
        data = data if isinstance(data, dict) else {}
        if engine == "transit" or not engine and TRANSIT_ROUTE.match(route):
            yield from _transit(route, sent, data)
            return
        if writes and "/data/" in f"/{route}/" and _filled(sent.get("data")):
            yield _kv_value("request", "kv-v2.data", sent["data"])
        elif writes and _filled(sent) and not VAULT_LOGICAL <= received.keys():
            self.held.append((server, route, ctx, _kv_value("request", "kv", sent)))
        if request.method != "GET":
            return
        if "metadata" in data and "data" in data:
            if _filled(data["data"]):
                yield _kv_value("response", "kv-v2.data", data["data"])
        elif engine in ("kv", "generic", "cubbyhole") and _filled(data):
            names = data.keys()
            described = any(names <= known for known in VAULT_NOT_A_SECRET) \
                or {"current_version", "versions"} <= names
            if not described or names == {"keys"} and not isinstance(data["keys"], list):
                self.kv_mounts.add((server, route.rpartition("/")[0] + "/"))
                yield _kv_value("response", engine, data)

    def pending(self) -> Iterator[tuple[Any, StoredValue]]:
        for server, route, ctx, value in self.held:
            if any(server == known and route.startswith(prefix)
                   for known, prefix in self.kv_mounts):
                self.untyped.append((ctx, value))
        for ctx, value in self.untyped:
            key = next((raw for raw in _key_candidates(value) if raw in self.keys), None)
            yield ctx, value if key is None else replace(value, value=key, key_length=len(key))
        self.held.clear()
        self.untyped.clear()
        self.keys.clear()


def _transit(route: str, sent: dict, data: dict) -> Iterator[StoredValue]:
    where = f"/{route}"
    if "/encrypt/" in where or "/datakey/" in where or "/decrypt/" in where:
        batches = (("request", sent, "batch_input"), ("response", data, "batch_results"))
        for side, body, batch in batches:
            items = body.get(batch) if isinstance(body.get(batch), list) else []
            for item in [body, *items]:
                raw = _b64(item.get("plaintext")) if isinstance(item, dict) else b""
                if raw:
                    yield StoredValue(side, "vault", "transit.plaintext", raw,
                                      len(raw) if "/datakey/" in where else 0)
    elif "/export/" in where and isinstance(data.get("keys"), dict):
        for text in data["keys"].values():
            raw = _b64(text) or (text.encode() if isinstance(text, str) else b"")
            if raw:
                yield StoredValue("response", "vault", "transit.export", raw,
                                  0 if raw.startswith(b"-----") else len(raw))


def _barbican(request: HttpMessage, response: HttpMessage | None, path: str, sent: dict,
              status: int) -> Iterator[StoredValue]:
    if "payload_content_type" in sent and isinstance(sent.get("payload"), str) and sent["payload"]:
        raw = _b64(sent["payload"]) if sent.get("payload_content_encoding") == "base64" else b""
        bits = sent.get("bit_length")
        is_key = raw and isinstance(bits, int) and len(raw) * 8 == bits
        yield StoredValue("request", "barbican", "payload", raw or sent["payload"].encode(),
                          len(raw) if is_key else 0)
    if request.method == "PUT" and BARBICAN_SECRET.match(path) and request.body:
        yield StoredValue("request", "barbican", "payload", request.body)
    if request.method == "GET" and status == 200 and response is not None and response.body:
        accept = request.headers.get("accept", "")
        if BARBICAN_PAYLOAD.match(path) or (
                BARBICAN_SECRET.match(path) and accept and "json" not in accept
                and "json" not in response.headers.get("content-type", "") and "*/*" != accept):
            yield StoredValue("response", "barbican", "payload", response.body)
