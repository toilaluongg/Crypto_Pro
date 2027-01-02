"""Causes of the wrong findings of blind round 11: attack strings, sessions that never started and
values that open nothing. Each rule must keep the good case an exploitable finding.
"""
from __future__ import annotations

import base64

import pytest
from test_blind_round_10 import page, web
from test_capture_blind_round import classes
from test_foreign_captures import scan, talk

from keynonce_guard.capture.values import is_attack, is_placeholder
from keynonce_guard.exploitability import assess

ATTACK, FIELD = "ATTACK_STRING_SENT_AS_LOGIN", "CREDENTIAL_FIELD_IN_CLEARTEXT_MESSAGE"


@pytest.mark.parametrize(("value", "attack"), [
    ("${jndi:ldap://a/b}", True), ("x:${${lower:j}ndi:${lower:l}dap://a/b}", True),
    ("' or '1'='1", True), ("admin' --", True), ("1' UNION SELECT 1,2", True),
    ("<script>alert(1)</script>", True), ("../../../etc/passwd", True), ("a;id;", True),
    ("O'Brien-2024", False), ("Tr0ub4dor&3", False), ("$ecret{1}", False), ("it's-or-not", False),
    ("a'b\"c#d;e|f", False), ("correct horse battery", False), ("${x", False)])
def test_attack_strings_and_odd_passwords(value, attack) -> None:
    assert is_attack(value) is attack


@pytest.mark.parametrize(("value", "empty"), [
    ("EMPTY", True), ("null", True), ("<token>", True), ("your-api-key", True), ("no-key", True),
    ("not_needed", True), ("a8f3", False), ("emptyhanded77", False), ("nonexistent", False)])
def test_placeholders(value, empty) -> None:
    assert is_placeholder(value) is empty


@pytest.mark.parametrize(("pair", "code"), [
    (b"log4shell:${${lower:j}ndi:ldap://a.example/x}", ATTACK), (b"' or 1=1 --:x", ATTACK),
    (b"bob:Canary77", "HTTP_BASIC_AUTH_CLEARTEXT")])
def test_an_attack_in_basic_auth_is_no_account(tmp_path, pair, code) -> None:
    head = b"GET / HTTP/1.1\r\nAuthorization: Basic " + base64.b64encode(pair)
    assert web(tmp_path, head, page(b"x")) == {
        code: "unproven" if code == ATTACK else "exploitable"}


@pytest.mark.parametrize(("body", "code"), [
    (b"username=bob&password=%27+or+%271%27%3D%271", ATTACK),
    (b"username=admin%27+--&password=Canary77", ATTACK),
    (b"username=bob&password=Canary77&comment=a%27+or+b", FIELD)])
def test_sql_injection_in_a_login_form(tmp_path, body, code) -> None:
    found = web(tmp_path, b"POST /login HTTP/1.1", page(b"Welcome"), body)
    assert found == {code: "unproven" if code == ATTACK else "exploitable"}


@pytest.mark.parametrize(("target", "back"), [
    (b"/error", True), (b"/login", True), (b"/auth/sign-in/", True), (b"/login.php", True),
    (b"/index.php?error=1", True), (b"/home?x=1&login_failed=1", True), (b"/home", False),
    (b"/dashboard?from=/login", False), (b"/login/success", False), (b"/terror", False)])
def test_a_login_that_is_sent_back(tmp_path, target, back) -> None:
    found = web(tmp_path, b"POST /login HTTP/1.1",
                page(b"", b"302 Found", b"Location: " + target + b"\r\n"), b"user=a&password=Canary77")
    assert found == ({"LOGIN_SENT_BACK_BY_SERVER": "unproven"} if back else {FIELD: "exploitable"})


@pytest.mark.parametrize(("token", "found"), [(b"EMPTY", False), (b"Canary77", True)])
def test_a_placeholder_token(tmp_path, token, found) -> None:
    head = b"GET /v1 HTTP/1.1\r\nAuthorization: Bearer " + token
    assert bool(web(tmp_path, head, page(b"x"))) is found


def test_a_form_field_called_key_may_be_anything(tmp_path) -> None:
    value = base64.b64encode(bytes(range(90))).replace(b"+", b"%2B").replace(b"=", b"%3D")
    assert web(tmp_path, b"POST /a.php HTTP/1.1", page(b"x"), b"key=" + value) == {
        "VALUE_NAMED_KEY_IN_FORM": "unproven"}


@pytest.mark.parametrize(("name", "issued", "code"), [
    (b"rememberMe", False, "SESSION_COOKIE_IN_CLEARTEXT"),
    (b"rememberMe", True, "LOGIN_COOKIE_IN_CLEARTEXT"),
    (b"remember-me", False, "LOGIN_COOKIE_IN_CLEARTEXT")])
def test_a_remember_me_cookie_that_no_server_gave(tmp_path, name, issued, code) -> None:
    cookie = name + b"=" + b"Canary77" * 4
    get = b"GET /a HTTP/1.1\r\nHost: a.example\r\n"
    first = page(b"x", more=b"Set-Cookie: " + cookie + b"; Path=/\r\n" if issued else b"")
    said = talk(("c", get + b"\r\n"), ("s", first), ("c", get + b"Cookie: " + cookie + b"\r\n\r\n"),
                ("s", page(b"y")), port=80)
    assert code in classes(scan(tmp_path, said.write()))
    assert (code == "LOGIN_COOKIE_IN_CLEARTEXT") is (
        "LOGIN_COOKIE_IN_CLEARTEXT" in classes(scan(tmp_path, said.write())))


@pytest.mark.parametrize(("sent", "expected"), [
    ([b"PASS guest@", b"USER anonymous"], {}),  # the packets are in the wrong order
    ([b"PASS Canary77"], {"PASSWORD_WITHOUT_ITS_ACCOUNT": "unproven"}),
    ([b"PASS Canary77", b"USER bob"], {"FTP_OR_POP3_PASS_COMMAND": "exploitable"}),
    ([b"PASS Canary77", b"NICK bob"], {"FTP_OR_POP3_PASS_COMMAND": "exploitable"}),
    ([b"USER bob", b"PASS Canary77"], {"FTP_OR_POP3_PASS_COMMAND": "exploitable"})])
def test_ftp_password_and_its_account(tmp_path, sent, expected) -> None:
    said = [part for line in sent for part in (("c", line + b"\r\n"), ("s", b"230 ok\r\n"))]
    assert classes(scan(tmp_path, talk(*said, port=21).write())) == expected


@pytest.mark.parametrize(("port", "request_", "yes", "no"), [
    (514, b"1022\0root\0root\0id\0", "R_COMMAND_TRUSTS_ADDRESS_WITHOUT_ENCRYPTION",
     "R_COMMAND_NOT_ACCEPTED_IN_CAPTURE"),
    (513, b"\0root\0root\0xterm/9600\0", "R_COMMAND_TRUSTS_ADDRESS_WITHOUT_ENCRYPTION",
     "R_COMMAND_NOT_ACCEPTED_IN_CAPTURE"),
    (512, b"0\0root\0Canary77\0id\0", "REXEC_PASSWORD_CLEARTEXT", "PASSWORD_REFUSED_BY_SERVER")])
def test_r_commands_need_the_zero_byte_of_the_server(tmp_path, port, request_, yes, no) -> None:
    run = lambda *answer: classes(scan(tmp_path, talk(
        ("c", request_), *(("s", a) for a in answer), port=port).write()))
    assert run(b"\0uid=0(root)\n") == {yes: "exploitable"}
    assert run(b"\x01Permission denied.\n") == {no: "unproven"}
    assert set(run().values()) == {"unproven"}


def record(kind: int, body: bytes) -> bytes:
    return bytes([kind, 3, 1]) + len(body).to_bytes(2, "big") + body


def handshake(suite: bytes, *more) -> list[tuple[str, bytes]]:
    hello = b"\x03\x01" + b"c" * 32 + b"\0" + b"\0\x04" + suite + b"\0\x2f" + b"\x01\0"
    answer = b"\x03\x01" + b"s" * 32 + b"\0" + suite + b"\0"
    return [("c", record(22, b"\x01" + len(hello).to_bytes(3, "big") + hello)),
            ("s", record(22, b"\x02" + len(answer).to_bytes(3, "big") + answer)), *more]


@pytest.mark.parametrize("suite", [b"\0\x03", b"\0\x18", b"\0\x09", b"\0\x01"])
def test_a_handshake_that_stops_is_no_session(tmp_path, suite) -> None:
    done = handshake(suite, ("c", record(20, b"\x01") + record(22, b"e" * 40)),
                     ("s", record(20, b"\x01") + record(22, b"e" * 40)))
    kinds = lambda parts: set(classes(scan(tmp_path, talk(*parts, port=443).write())).values())
    assert "exploitable" in kinds(done)
    assert "exploitable" not in kinds(handshake(suite)) and "unproven" in kinds(handshake(suite))
    # only the answers were captured: nothing says that the handshake stopped
    assert "exploitable" in kinds(handshake(suite)[1:])


def test_a_probe_does_not_need_to_finish_the_handshake() -> None:
    evidence = {"reason_codes": ["EXPORT_GRADE_CIPHER_SUITE"], "occurrence_count": 1,
                "occurrences": [{"flow": "10.0.0.1:1->10.0.0.2:443", "handshake": "not_finished"}]}
    assert assess("KN010", evidence, probed=True)["class"] == "exploitable"
    assert assess("KN010", evidence)["class"] == "unproven"
