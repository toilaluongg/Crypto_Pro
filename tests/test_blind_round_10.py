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


@pytest.mark.parametrize(("body", "code"), [
    (b'{"code":500,"msg":"sai","content":null}', REFUSED), (b'{"code":200,"msg":null}', FIELD),
    (b'{"code":0,"data":{"id":4004}}', FIELD), (b'{"status":"401"}', REFUSED),
    (b'{"user":{"logged_in":false}}', REFUSED), (b'{"user":{"logged_in":true}}', FIELD),
    (b"Unable to connect to database: refused", "LOGIN_ANSWERED_WITH_AN_ERROR"),
    (b"Unable to connect to: app@localhost. Error:", "LOGIN_ANSWERED_WITH_AN_ERROR"),
    (b"Welcome, admin", FIELD)])
def test_the_page_says_whether_the_login_worked(tmp_path, body, code) -> None:
    found = web(tmp_path, b"POST /login HTTP/1.1", page(body), b"username=a&password=Canary77")
    assert found == {code: "exploitable" if code == FIELD else "unproven"}


def jwt() -> bytes:
    part = lambda v: base64.urlsafe_b64encode(json.dumps(v).encode()).rstrip(b"=")
    return part({"alg": "HS256"}) + b"." + part({"sub": "canary"}) + b"." + b"c" * 43


@pytest.mark.parametrize(("status", "code"), [
    (b"200 OK", "JWT_BEARER_TOKEN_IN_CLEARTEXT"), (b"403 Forbidden", "TOKEN_REFUSED_BY_SERVER"),
    (b"401 Unauthorized", "TOKEN_REFUSED_BY_SERVER")])
def test_a_refused_token_opens_nothing(tmp_path, status, code) -> None:
    found = web(tmp_path, b"GET /a HTTP/1.1\r\nX-Data: " + jwt(), page(b"x", status))
    assert found[code] == ("exploitable" if status[:1] == b"2" else "unproven")
    assert len({"JWT_BEARER_TOKEN_IN_CLEARTEXT", "TOKEN_REFUSED_BY_SERVER"} & set(found)) == 1


@pytest.mark.parametrize(("answer", "code"), [
    (page(b"inbox"), "LOGIN_COOKIE_IN_CLEARTEXT"),
    (page(b'<form><input type="password"></form>'), "SESSION_COOKIE_IN_CLEARTEXT"),
    (page(b"x", more=b"Set-Cookie: rememberMe=deleteMe; Path=/\r\n"), "SESSION_COOKIE_IN_CLEARTEXT"),
    (page(b"", b"302 Found", b"Location: /account/login?next=/\r\n"), "SESSION_COOKIE_IN_CLEARTEXT"),
    (page(b"", b"302 Found", b"Location: /home\r\n"), "LOGIN_COOKIE_IN_CLEARTEXT")])
def test_a_login_cookie_the_server_does_not_know(tmp_path, answer, code) -> None:
    found = web(tmp_path, b"GET / HTTP/1.1\r\nCookie: remember-me=Canary77Canary77Canary77", answer)
    assert set(found) == {code}


@pytest.mark.parametrize(("value", "found"), [
    (b"no", False), (b"Ym9i", False), (b"Ym9iOkNhbmFyeQ==", True), (b"Ym9iOkNhbmFyeQ", True)])
def test_basic_needs_a_user_and_a_password(tmp_path, value, found) -> None:
    result = web(tmp_path, b"GET / HTTP/1.1\r\nAuthorization: Basic " + value, page(b"x"))
    assert ("HTTP_BASIC_AUTH_CLEARTEXT" in result) is found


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


def test_telnet_seen_from_the_server_side_only(tmp_path) -> None:
    found = classes(scan(tmp_path, talk(("s", b"\xff\xfd\x18login: \r\nPassword: "), ("s", b"\r\n$ "),
                                        port=23).write()))
    assert found == {"TELNET_PASSWORD_PROMPT_WITHOUT_ANSWER": "unproven"}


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
    hits = [h for h in run_analytics(events, learn_baseline(events)) if h.rule_id == "KN022"]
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


@pytest.mark.parametrize("answer", [
    packed(REJECT, b"gzip"), packed(REJECT, b"deflate"), packed(REJECT, b"deflate", raw=True),
    packed(REJECT, b"gzip")[:-9],                                         # the capture lost the end
    b"HTTP/1.0 200 OK\r\nServer: a\r\n\r\n" + REJECT,                     # ends with the connection
    b"HTTP/1.1 100 Continue\r\n\r\n" + page(REJECT),
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1a\r\n" + REJECT + b"\r\n0\r\n\r\n"])
def test_the_answer_is_read_however_it_is_sent(tmp_path, answer) -> None:
    assert len(REJECT) == 0x1A
    found = classes(scan(tmp_path, talk(("c", LOGIN), ("s", answer), port=80).write()))
    assert found == {REFUSED: "unproven"}


@pytest.mark.parametrize("first", [
    (GET, page(b"z" * (3 * 1024 * 1024))),                                # larger than what is kept
    (GET.replace(b"GET", b"HEAD"), b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n"),
    (GET, b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5000\r\n\r\n")])
def test_what_follows_an_unusual_answer_is_still_read(tmp_path, first) -> None:
    sent = [("s", first[1][i:i + 1400]) for i in range(0, len(first[1]), 1400)]
    found = classes(scan(tmp_path, talk(("c", first[0]), *sent, ("c", LOGIN), ("s", page(REJECT)),
                                        port=80).write()))
    assert found == {REFUSED: "unproven"}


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
