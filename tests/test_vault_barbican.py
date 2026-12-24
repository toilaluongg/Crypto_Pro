"""Adapters for HashiCorp Vault audit logs and Barbican key lists.

The records are cut from the logs of a real Vault 2.2.3 and a real Barbican 23.0.0 (lab values).
"""

from __future__ import annotations

import json

import pytest

from keynonce_guard.bundle import route
from keynonce_guard.hunt.adapters import DENIED, ERROR, SUCCESS, parse_log
from keynonce_guard.hunt.service import HuntScanService
from keynonce_guard.keylifecycle import parse_inventory

BASELINE = b"principals: ['approle:barbican']\nautomation_principals: ['approle:barbican']\n"
SERVICE = {"display_name": "approle", "metadata": {"role_name": "barbican"}}


def pair(verb: str, path: str, engine: str, auth: dict, *, error: str = "", reply: bool = True,
         second: int = 0) -> list[dict]:
    common = {"time": f"2026-12-22T10:03:{second:02d}.547008221Z", "auth": auth,
              "request": {"id": f"{verb}-{second}", "operation": verb, "path": path,
                          "mount_type": engine, "mount_point": path.split("/")[0] + "/",
                          "remote_address": "127.0.0.1",
                          "headers": {"user-agent": ["python-requests/2.34.2"]}}}
    if error:
        common["error"] = error
    return [{**common, "type": "request"},
            {**common, "type": "response"} | ({"response": {"mount_type": engine}} if reply else {})]


def log(*pairs: list[dict]) -> bytes:
    return "".join(json.dumps(r) + "\n" for rows in pairs for r in rows).encode()


@pytest.mark.parametrize(("verb", "path", "engine", "operation"), [
    ("read", "secret/data/app", "kv", "secret.read"),
    ("read", "old/x", "kv", "secret.read"),
    ("read", "secret/metadata/app", "kv", "other"),
    ("create", "secret/data/app", "kv", "secret.create"),
    ("delete", "secret/metadata/app", "kv", "key.destroy"),
    ("update", "secret/destroy/app", "kv", "key.destroy"),
    ("update", "transit/decrypt/k1", "transit", "key.use"),
    ("update", "transit/datakey/plaintext/k1", "transit", "key.use"),
    ("update", "transit/encrypt/k1", "transit", "other"),
    ("read", "transit/export/encryption-key/k1", "transit", "secret.read"),
    ("delete", "transit/keys/k1", "transit", "key.destroy"),
    ("read", "sys/internal/ui/mounts/secret/app", "system", "other"),
])
def test_vault_operations(verb, path, engine, operation) -> None:
    events, seen = parse_log("vault-audit.log", log(pair(verb, path, engine, SERVICE)))
    assert [(e.operation, e.principal, e.result) for e in events] == [
        (operation, "approle:barbican", SUCCESS)]  # one event for the two lines
    assert seen == {"vault": 2}


def test_vault_outcomes_and_people() -> None:
    bob = {"display_name": "userpass-bob", "metadata": {"username": "bob"}}
    events, _ = parse_log("vault-audit.log", log(
        pair("read", "secret/data/a", "kv", bob,
             error="1 error occurred:\n\t* permission denied\n\n"),
        pair("read", "secret/data/none", "kv", bob, reply=False)))
    assert [(e.principal, e.principal_type, e.result) for e in events] == [
        ("userpass-bob", "human", DENIED), ("userpass-bob", "human", ERROR)]


def test_administrator_reading_every_secret_stands_out() -> None:
    normal = [pair("read", f"secret/data/{n}", "kv", SERVICE, second=n) for n in range(20)]
    admin = [pair("read", f"secret/data/{n}", "kv", {"display_name": "root"}, second=30 + n)
             for n in range(12)]
    scan = HuntScanService(None).scan_uploads
    assert scan([("vault-audit.log", log(*normal))], BASELINE).findings == []
    found = scan([("vault-audit.log", log(*normal, *admin))], BASELINE).findings
    assert [f.rule_id for f in found] == ["KN021", "KN022"]


def test_barbican_key_list() -> None:
    entry = {"created": "2026-12-22T10:03:08", "status": "ACTIVE", "name": "data-key",
             "secret_type": "symmetric", "expiration": "2027-06-30T00:00:00", "algorithm": "aes",
             "bit_length": 256, "mode": "gcm", "creator_id": "lab-client",
             "secret_ref": "https://kms.example/v1/secrets/1d8fc514"}
    data = json.dumps({"secrets": [entry, {**entry, "secret_type": "passphrase"},
                                   {**entry, "expiration": None, "mode": None}],
                       "total": 3}).encode()
    first, second = parse_inventory("barbican-secrets.json", data)
    assert (first.owner, first.purposes, first.state) == ("lab-client", ["encrypt"], "active")
    assert first.expires.year == 2027 and second.expires is None
    assert second.purposes == ["not_recorded_by_barbican"]
    assert route("keys/barbican-secrets.json", data) == "keys"
