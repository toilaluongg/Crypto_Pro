"""KN018/K05.2 for values that a secret store receives or returns in cleartext.

The Vault and Barbican messages have the form that Vault 2.2.3 and Barbican 23.0.0 really sent in
the lab (values replaced); AWS and Kubernetes follow their published API formats.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime

import pytest
from test_capture import settings

from keynonce_guard.capture.service import CaptureScanService
from keynonce_guard.review import compare_scans
from keynonce_guard.storage import EvidenceStore
from lab.securevault.net import Capture, TcpConnection

KEY = bytes(range(7, 39))
KEY64 = base64.b64encode(KEY).decode()
UUID = "9b2f0c1e-6d1a-4b52-9a57-3f0f6f1f2a11"
TOKEN = "X-Vault-Token: hvs.CanaryToken123456\r\n"
# an unsigned JWT (alg=none)
UNSIGNED = "Authorization: Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJib2IifQ.\r\n"
VERSION = {"created_time": "2026-12-22T10:12:36Z", "custom_metadata": None, "deletion_time": "",
           "destroyed": False, "version": 1}


def envelope(data, engine="kv", **extra) -> dict:
    return {"request_id": "8afd33e7", "lease_id": "", "renewable": False, "lease_duration": 0,
            "data": data, "wrap_info": None, "warnings": None, "auth": None,
            "mount_type": engine, **extra}


def call(method, path, sent=None, received=None, *, head=TOKEN, status=200, kind="application/json"):
    def body(value) -> bytes:
        return b"" if value is None else value if isinstance(value, bytes) \
            else json.dumps(value).encode()
    a, b = body(sent), body(received)
    return (f"{method} {path} HTTP/1.1\r\nHost: x\r\n{head}Content-Length: {len(a)}\r\n\r\n".encode()
            + a, f"HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\nContent-Length: {len(b)}\r\n\r\n"
            .encode() + b)


def scan(tmp_path, *calls, store=None):
    out = Capture(datetime(2026, 12, 1, 9, 0, tzinfo=UTC))
    conn = TcpConnection(out, "10.9.0.1", 40101, "10.9.0.2", 8200, 11)
    for request, response in calls:
        conn.send("c", request)
        conn.send("s", response)
    conn.close()
    return CaptureScanService(settings(tmp_path), store).scan_uploads(
        [("a.pcapng", out.write())]).findings


def stored(findings) -> list[tuple[str, str]]:
    """(rule, API part) of every stored value, without the token that each request carries."""
    return sorted((f.rule_id, o["field"]) for f in findings for o in f.evidence["occurrences"]
                  if o["field"] not in ("xvaulttoken", "xauthtoken"))


V2 = call("GET", "/v1/secret/data/app", None,
          envelope({"data": {"pin": "Canary-1"}, "metadata": VERSION}))




@pytest.mark.parametrize("exchange", [
    call("GET", "/v1/secret/metadata/app", None, envelope(
        {"current_version": 1, "versions": {"1": VERSION}, "max_versions": 0})),
    call("LIST", "/v1/secret/metadata", None, envelope({"keys": ["app", "db"]})),
    call("GET", "/v1/secret/subkeys/app", None, envelope(
        {"metadata": VERSION, "subkeys": {"pin": None}})),
    call("GET", "/v1/secret/config", None, envelope(
        {"cas_required": False, "delete_version_after": "0s", "max_versions": 5})),
    call("POST", "/v1/secret/config", {"max_versions": 5}, status=204),
    call("GET", "/v1/secret/data/gone", None, envelope({"data": None, "metadata": VERSION}, ""),
         status=404),
    call("GET", "/v1/transit/keys/k1", None, envelope({"keys": {"1": 1797934356}}, "transit")),
    call("POST", "/v1/transit/decrypt/k1", {"ciphertext": "vault:v1:x"}, {"errors": ["x"]},
         status=400),
    call("POST", "/v1/sys/mounts/team", {"type": "kv"}, status=204),
    call("GET", f"/v1/secrets/{UUID}", None, {"name": "a", "algorithm": "aes", "bit_length": 256},
         head="Accept: application/json\r\n"),
    call("GET", f"/v1/secrets/{UUID}/payload", None, {"code": 404}, head="", status=404),
    call("GET", "/api/items", None, {"data": {"pin": "an ordinary answer"}}, head=""),
    call("POST", "/api/events", {"kind": "Secret", "data": {"a": "not Kubernetes"}}, head=""),
])
def test_names_versions_and_ciphertext_are_silent(tmp_path, exchange) -> None:
    assert stored(scan(tmp_path, exchange)) == []




def test_opaque_value_is_a_key_when_it_equals_a_declared_key(tmp_path) -> None:
    """Barbican declares the key to its client but writes it to Vault as "opaque"."""
    declared = call("POST", "/v1/secrets", {
        "payload": KEY64, "payload_content_type": "application/octet-stream",
        "payload_content_encoding": "base64", "bit_length": 256}, head="", status=201)
    opaque = call("POST", "/v1/secret/data/1", {"data": {"type": "opaque", "value": KEY.hex(),
                                                         "bit_length": None}}, envelope(VERSION))
    returned = call("GET", f"/v1/secrets/{UUID}/payload", None, KEY, head="",
                    kind="application/octet-stream")
    assert [s for s in stored(scan(tmp_path, opaque)) if s[0] == "K05.2"] == []
    # the order in the capture does not matter
    found = stored(scan(tmp_path, returned, opaque, declared))
    assert [s for s in found if s[0] == "K05.2"] == [
        ("K05.2", "kv-v2.data"), ("K05.2", "payload"), ("K05.2", "payload")]


def test_no_stored_value_reaches_a_result(tmp_path) -> None:
    store = EvidenceStore(tmp_path / "db.sqlite")
    datakey = call("POST", "/v1/transit/datakey/plaintext/k1", {},
                   envelope({"plaintext": KEY64}, "transit"))
    found = scan(tmp_path, V2, datakey, store=store)
    text = json.dumps([f.model_dump(mode="json") for f in found]).encode()
    for blob in (text, (tmp_path / "db.sqlite").read_bytes()):
        for secret in (b"Canary", KEY64.encode(), KEY.hex().encode(), KEY):
            assert secret not in blob


def _links(tmp_path, store, *ports) -> str:
    """One scan of the same leak on each of the given service ports."""
    out = Capture(datetime(2026, 12, 1, 9, 0, tzinfo=UTC))
    for index, port in enumerate((*ports, 9999)):
        conn = TcpConnection(out, "10.9.0.1", 40101 + index, "10.9.0.2", port, 11 + index)
        conn.send("c", call("GET", "/", head="" if port == 9999 else UNSIGNED)[0])
        conn.close()
    return CaptureScanService(settings(tmp_path), store).scan_uploads(
        [("a.pcapng", out.write())]).summary.scan_id


@pytest.mark.parametrize(("before", "after", "expected"), [
    ((8200, 8201), (), (2, 0, 0)),          # both links fixed: two, not one
    ((8200, 8201), (8201,), (1, 1, 0)),     # the open link is not hidden by the fixed one
    ((8200,), (8200, 8201), (0, 1, 1)),     # a new leak is not hidden by the old one
    ((8200,), (8300,), (0, 1, 0)),          # one service that moved is still the same finding
])
def test_retest_counts_each_link(tmp_path, before, after, expected) -> None:
    store = EvidenceStore(tmp_path / "db.sqlite")
    diff = compare_scans(store, _links(tmp_path, store, *before), _links(tmp_path, store, *after))
    counts = diff["summary"]
    assert (counts["fixed"], counts["persisting"], counts["new"]) == expected
    if after == (8201,):
        endpoint = store.get_finding(diff["persisting"][0]["finding_id"]).evidence["endpoints"]
        assert endpoint == ["10.9.0.2:8201<http>"]
