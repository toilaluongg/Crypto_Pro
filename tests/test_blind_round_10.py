"""Causes of the wrong findings and the misses of blind round 10 and of the real CloudTrail log.

Each rule must also keep the good case: a login that was accepted is still an exploitable finding.
"""
from __future__ import annotations

import base64
import json
import zlib
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from test_capture_blind_round import classes
from test_foreign_captures import scan, talk
from test_legacy_protocols import ntlm

from keynonce_guard.capture.http import MAX_BODY, MAX_UNPACKED, parse_http_stream
from keynonce_guard.capture.legacy import _smb_answers
from keynonce_guard.capture.reassembly import HalfStream
from keynonce_guard.hunt.adapters import parse_log
from keynonce_guard.hunt.analytics import learn_baseline, run_analytics

FIELD, REFUSED = "CREDENTIAL_FIELD_IN_CLEARTEXT_MESSAGE", "PASSWORD_REFUSED_BY_SERVER"


def web(tmp_path, head: bytes, answer: bytes, body: bytes = b"") -> dict[str, str]:
    request = head + b"\r\nHost: a.example\r\n"
    if body:
        request += (b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n"
                    % len(body))
    return classes(scan(tmp_path, talk(("c", request + b"\r\n" + body), ("s", answer),
                                       port=80).write()))


def page(body: bytes, status: bytes = b"200 OK", more: bytes = b"") -> bytes:
    return b"HTTP/1.1 %s\r\n%sContent-Length: %d\r\n\r\n%s" % (status, more, len(body), body)




def jwt() -> bytes:
    part = lambda v: base64.urlsafe_b64encode(json.dumps(v).encode()).rstrip(b"=")
    return part({"alg": "HS256"}) + b"." + part({"sub": "canary"}) + b"." + b"c" * 43








def test_a_pem_block_has_to_hold_a_key(tmp_path) -> None:
    real = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption())
    lines = real.split(b"\n")
    fake = b"\n".join([lines[0], b"MIIEowIBAAKCAQEA" + b"x" * 48, *lines[2:]])
    for body, code, kind in ((real, "PRIVATE_KEY_PEM_ON_WIRE_CLEARTEXT", "exploitable"),
                             (real.replace(b"\n", b"\\n"), "PRIVATE_KEY_PEM_ON_WIRE_CLEARTEXT",
                              "exploitable"),
                             (fake, "PRIVATE_KEY_PEM_THAT_DOES_NOT_DECODE", "unproven")):
        assert web(tmp_path, b"GET /k HTTP/1.1", page(body)) == {code: kind}


def smb2(state: int, flags: int) -> bytes:
    return (b"\xfeSMB\x40\0\1\0" + state.to_bytes(4, "little") + b"\1\0" + bytes(50) + b"\x09\0"
            + flags.to_bytes(2, "little") + bytes(4))


def smb1(state: int, action: int) -> bytes:
    return (b"\xffSMB\x73" + state.to_bytes(4, "little") + b"\x88" + bytes(22) + b"\x03\xff\0\0\0"
            + action.to_bytes(2, "little") + bytes(4))


@pytest.mark.parametrize(("answer", "why"), [
    (smb2(0, 0), ""), (smb2(0, 1), "NTLM_LOGON_TAKEN_AS_GUEST"), (smb1(0, 0), ""),
    (smb1(0, 1), "NTLM_LOGON_TAKEN_AS_GUEST"), (smb2(0, 4), ""),
    (smb2(0xC000006D, 0), "NTLM_RESPONSE_REFUSED_BY_SERVER")])
def test_a_guest_logon_proves_no_account(tmp_path, answer, why) -> None:
    half = HalfStream()
    half.offsets, half.frames = [0], [7]
    half.data = bytearray(answer)
    assert _smb_answers(half, answer) == [(7, why)]
    result = classes(scan(tmp_path, talk(("c", ntlm(24)), ("s", answer), port=445).write()))
    assert result == ({why: "unproven"} if why else {"NTLMV1_RESPONSE_DES": "exploitable"})




def call(second: int, name: str, params: dict) -> dict:
    return {"eventVersion": "1.08", "eventSource": "ssm.amazonaws.com", "eventName": name,
            "eventTime": (datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=second)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"), "awsRegion": "us-east-1", "eventID": f"e{second}",
            "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::1:user/a"},
            "requestParameters": params}


@pytest.mark.parametrize(("per_call", "found"), [(10, True), (2, False)])
def test_one_call_can_read_many_parameters(per_call, found) -> None:
    records = [call(n, "GetParameters", {"names": [f"/p/{n}-{i}" for i in range(per_call)]})
               for n in range(3)]
    events, _ = parse_log("a.json", json.dumps({"Records": records}).encode())
    hits = [h for h in run_analytics(events, learn_baseline(events)) if h.rule_id == "K12.2"]
    assert bool(hits) is found
    if hits:
        assert hits[0].detail["distinct_resources"] == 3 * per_call


GET = b"GET /a HTTP/1.1\r\nHost: a.example\r\n\r\n"
LOGIN = (b"POST /login HTTP/1.1\r\nHost: a.example\r\nContent-Type: application/x-www-form-urlencoded"
         b"\r\nContent-Length: 28\r\n\r\nusername=ab&password=Canary7")
REJECT = b'{"error":"wrong password"}'


def packed(body: bytes, encoding: bytes, raw: bool = False) -> bytes:
    tool = zlib.compressobj(wbits=31 if encoding == b"gzip" else -15 if raw else 15)
    return page(tool.compress(body) + tool.flush(), more=b"Content-Encoding: " + encoding + b"\r\n")






def test_a_key_in_a_compressed_answer(tmp_path) -> None:
    pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    found = classes(scan(tmp_path, talk(("c", GET), ("s", packed(pem, b"gzip")), port=80).write()))
    assert found == {"PRIVATE_KEY_PEM_ON_WIRE_CLEARTEXT": "exploitable"}


def test_a_small_body_cannot_fill_the_memory() -> None:
    half = HalfStream()
    bomb = packed(bytes(200 * 1024 * 1024), b"gzip")
    half.offsets, half.frames, half.data = [0], [1], bytearray(bomb * 40)
    half.times = [0.0]
    sizes = [len(m.body) for m in parse_http_stream(half) if m.unpacked]
    assert len(bomb) < 400_000 and max(sizes) <= MAX_BODY and sum(sizes) <= MAX_UNPACKED
