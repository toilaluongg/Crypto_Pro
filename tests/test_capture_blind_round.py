"""Causes of wrong "exploitable" findings that captures from unseen sources showed.

First blind reading of 517 such captures: 49 of 63 findings called exploitable were (78 %).
"""
from __future__ import annotations

import struct

import pytest
from test_foreign_captures import A, B, raw_pcap, reasons, scan, talk, udp
from test_legacy_protocols import ntlm

from keynonce_guard.capture.layers import link_payload, wifi_header
from keynonce_guard.exploitability import assess


def classes(result) -> dict[str, str]:
    return {code: assess(f.rule_id, f.evidence)["class"] for f in result.findings
            for code in f.evidence["reason_codes"]}


BASIC = b"GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Basic Ym9iOkNhbmFyeQ==\r\n\r\n"


@pytest.mark.parametrize(("flow", "expected"), [
    ("10.0.0.1:4000->10.0.0.2:80", "exploitable"), ("127.0.0.1:4000->127.0.0.1:80", "unproven"),
    ("10.0.0.1:4000->10.0.0.1:80", "unproven"), ("::1:4000->::1:80", "unproven"),
    ("10.0.0.1:4000->169.254.169.254:80", "unproven"),
    ("127.0.0.1:4000->10.0.0.2:80", "exploitable"), ("20:28:18:a0:a9:d2->00:90:1a:a4:10:be",
                                                    "exploitable")])
def test_traffic_inside_one_machine_reaches_no_listener(flow, expected) -> None:
    evidence = {"reason_codes": ["HTTP_BASIC_AUTH_CLEARTEXT"], "occurrence_count": 1,
                "occurrences": [{"flow": flow}]}
    assert assess("KN018", evidence)["class"] == expected
    evidence["occurrences"].append({"flow": "10.0.0.1:5000->10.0.0.2:80"})
    evidence["occurrence_count"] = 2
    assert assess("KN018", evidence)["class"] == "exploitable"


def test_a_cut_list_of_occurrences_is_not_taken_for_all() -> None:
    evidence = {"reason_codes": ["HTTP_BASIC_AUTH_CLEARTEXT"], "occurrence_count": 90,
                "occurrences": [{"flow": "127.0.0.1:1->127.0.0.1:80"}]}
    assert assess("KN018", evidence)["class"] == "exploitable"


def test_a_nonce_used_twice_counts_on_any_machine() -> None:
    evidence = {"reason_codes": ["KEY_NONCE_PAIR_REPEATED_ON_WIRE"], "occurrence_count": 1,
                "occurrences": [{"flow": "127.0.0.1:1->127.0.0.1:80", "algorithm": "AES-GCM"}]}
    assert assess("KN004", evidence)["class"] == "exploitable"


def smb2_answer(state: int) -> bytes:
    return b"\0\0\0\x44\xfeSMB\x40\0\1\0" + struct.pack("<I", state) + b"\1\0" + bytes(50)


@pytest.mark.parametrize(("states", "expected"), [
    ([0xC000006D], {"NTLM_RESPONSE_REFUSED_BY_SERVER": "unproven"}),
    ([0], {"NTLMV1_RESPONSE_DES": "exploitable"}),
    ([], {"NTLMV1_RESPONSE_DES": "exploitable"}),
    ([0xC000006D, 0], {"NTLM_RESPONSE_REFUSED_BY_SERVER": "unproven",
                       "NTLMV1_RESPONSE_DES": "exploitable"})])
def test_each_windows_logon_has_its_own_answer(tmp_path, states, expected) -> None:
    logon = ("c", b"\0\0\1\0\xfeSMB" + ntlm(24))
    parts = [("s", smb2_answer(0xC0000016))]
    for state in states:
        parts += [logon, ("s", smb2_answer(state))]
    assert classes(scan(tmp_path, talk(*(parts if states else [*parts, logon]), port=445).write())
                   ) == expected


def snmp(community: bytes, kind: bytes) -> bytes:
    body = (b"\x02\x01\x01\x04" + bytes([len(community)]) + community + kind + b"\x0b"
            b"\x02\x01\x01\x02\x01\x00\x02\x01\x00\x30\x00")
    return b"\x30" + bytes([len(body)]) + body


def test_a_list_of_communities_is_guessing_until_one_is_answered(tmp_path) -> None:
    tries = [udp(A, 50000, B, 161, snmp(b"guess%d" % n, b"\xa0")) for n in range(6)]
    found = classes(scan(tmp_path, raw_pcap(tries), "a.pcap"))
    assert found == {"SNMP_COMMUNITY_GUESSES_WITHOUT_ANSWER": "unproven"}
    tries.append(udp(B, 161, A, 50000, snmp(b"guess3", b"\xa2")))
    assert "SNMP_COMMUNITY_CLEARTEXT" in reasons(scan(tmp_path, raw_pcap(tries), "a.pcap"))


@pytest.mark.parametrize(("answered", "expected"), [(True, "exploitable"), (False, "unproven")])
def test_an_ike_proposal_nobody_accepted_is_a_question(answered, expected) -> None:
    evidence = {"reason_codes": ["IKE_CIPHER_DES"], "occurrence_count": 1, "occurrences": [
        {"flow": "10.0.0.1:500->10.0.0.2:500", "answered": answered}]}
    assert assess("KN038", evidence)["class"] == expected


def test_wifi_frames_stored_in_ethernet(tmp_path) -> None:
    station, access_point = bytes.fromhex("008048243332"), bytes.fromhex("0090d0eb46e7")
    wifi = (b"\x08\x42\x02\x01" + station + access_point + access_point + b"\x90\xa0"
            + b"\x85\xd2\x17\x00" + bytes(40))
    frame = station + access_point + b"\x24\x52" + wifi
    assert classes(scan(tmp_path, raw_pcap([frame], 1), "a.pcap")) == {
        "WIFI_FRAME_ENCRYPTED_WITH_WEP_RC4": "exploitable"}


def test_a_probe_from_the_same_machine_still_judges_the_service() -> None:
    evidence = {"reason_codes": ["CERT_RSA_KEY_BELOW_2048"], "occurrence_count": 1, "occurrences": [
        {"flow": "127.0.0.1:1->127.0.0.1:443", "key_bits": 512}]}
    assert assess("KN015", evidence, probed=True)["class"] == "exploitable"
    assert assess("KN015", evidence)["class"] == "unproven"


PASS = [("s", b"220 hi\r\n"), ("c", b"USER bob\r\n"), ("s", b"331 pw\r\n"),
        ("c", b"PASS h4ck{i_G07}\r\n"), ("s", b"230 ok\r\n")]


def old_pcap(magic: int, header: int, order: str = "<", cut: int = 0) -> bytes:
    """The same conversation in the files of old tcpdump versions."""
    from io import BytesIO

    from dpkt.pcapng import Reader
    out = struct.pack(order + "IHHiIII", magic, 2, 4, 0, 0, 65535, 1)
    for ts, frame in Reader(BytesIO(talk(*PASS, port=21).write())):
        out += struct.pack(order + "IIII", int(ts), 5, len(frame), len(frame))
        out += bytes(header - 16) + bytes(frame)
    return out[: len(out) - cut]


@pytest.mark.parametrize(("magic", "header", "order"), [
    (0xA1B2C3D4, 16, "<"), (0xA1B2C3D4, 16, ">"), (0xA1B23C4D, 16, "<"), (0xA1B2C3D4, 24, "<"),
    (0xA1B2C3D4, 20, ">"), (0xA1B2CD34, 24, "<"), (0xA1B2CD34, 24, ">")])
def test_every_kind_of_pcap_record_header(tmp_path, magic, header, order) -> None:
    result = scan(tmp_path, old_pcap(magic, header, order), "a.pcap")
    assert "FTP_OR_POP3_PASS_COMMAND" in reasons(result)
    assert not any("hỏng" in w for w in result.stats.warnings)


@pytest.mark.parametrize("damage", ["cut", "size"])
def test_a_file_that_was_not_read_to_its_end_says_so(tmp_path, damage) -> None:
    data = old_pcap(0xA1B2C3D4, 16, cut=3) if damage == "cut" else (
        old_pcap(0xA1B2C3D4, 16) + b"\xff" * 40)
    assert any("bị cắt hoặc hỏng" in w for w in scan(tmp_path, data, "a.pcap").stats.warnings)


FORM = b"<form method=post><input type='password' name=password></form>" + b"<p>x</p>" * 100


@pytest.mark.parametrize(("body", "refused"), [
    (b"<p class=error>Invalid credentials!</p>" + FORM, True), (FORM, False),
    (b"<p>Help: what to do after an invalid password</p>" + b"<p>x</p>" * 100, False),
    (b'{"error":"Wachtwoord ongeldig"}', True), (b'{"success": false}', True),
    (b'{"error": null, "success": true}', False), (b'{"error":""}', False),
    ("Sai mật khẩu".encode(), True)])
def test_a_login_page_that_refuses_with_status_200(tmp_path, body, refused) -> None:
    form = b"user=bob&password=Canary77"
    request = (b"POST /login HTTP/1.1\r\nHost: a.example\r\nContent-Type: application/x-www-form-"
               b"urlencoded\r\nContent-Length: %d\r\n\r\n" % len(form)) + form
    answer = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
    found = reasons(scan(tmp_path, talk(("c", request), ("s", answer), port=80).write()))
    assert ("PASSWORD_REFUSED_BY_SERVER" in found) is refused
    assert ("PASSWORD_FORM_SHOWN_AGAIN" in found) is (body == FORM)
    assert ("CREDENTIAL_FIELD_IN_CLEARTEXT_MESSAGE" in found) is not (refused or body == FORM)


@pytest.mark.parametrize(("greeting", "found"), [
    (b"331 Give any password.\r\n331 \r\n", False), (b"331 Guest login ok, send e-mail\r\n", False),
    (b"331 Password required for bob\r\n", True)])
def test_ftp_server_that_takes_any_password(tmp_path, greeting, found) -> None:
    said = talk(("c", b"USER bob\r\n"), ("s", greeting), ("c", b"PASS 3.34.0\r\n"),
                ("s", b"230 ok\r\n"), port=21)
    assert ("FTP_OR_POP3_PASS_COMMAND" in reasons(scan(tmp_path, said.write()))) is found


@pytest.mark.parametrize("signed", [True, False])
def test_token_of_a_request_that_is_also_signed(tmp_path, signed) -> None:
    extra = b"x-adp-signature: " + b"QUJD" * 20 + b"\r\n" if signed else b""
    request = (b"GET /a HTTP/1.1\r\nHost: a.example\r\nx-adp-token: " + b"dG9rZW4x" * 8 + b"\r\n"
               + extra + b"\r\n")
    found = reasons(scan(tmp_path, talk(
        ("c", request), ("s", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), port=80).write()))
    assert ("TOKEN_OF_A_SIGNED_REQUEST" in found) is signed
    assert ("CREDENTIAL_FIELD_IN_CLEARTEXT_MESSAGE" in found) is not signed


def test_ccmp_frame_with_an_ht_control_field_is_not_wep() -> None:
    header = bytes.fromhex("88c12c0036de7350211b8e8ee0ef3e5e3333ffef3e5e00001006")
    control, ccmp = bytes.fromhex("4f000606"), bytes.fromhex("0100002000000000")
    assert wifi_header(header) == 30
    assert link_payload(105, header + control + ccmp + bytes(40)) is None
    plain = bytes([0x88, 0x41]) + header[2:]
    assert link_payload(105, plain + bytes.fromhex("01000000") + bytes(40)).kind == "wifi"


def test_eap_md5_as_the_logon_of_a_ppp_link(tmp_path) -> None:
    lines = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 9)]
    for n, code in enumerate((1, 2)):
        eap = bytes([code, 7, 0, 24, 4, 16]) + bytes(range(16)) + b"R1"
        frame = b"\xff\x03\xc2\x27" + eap
        lines.append(struct.pack("<IIII", 1_700_000_000 + n, 0, len(frame), len(frame)) + frame)
    assert any("EAP_MD5" in r for r in reasons(scan(tmp_path, b"".join(lines), "a.pcap")))


def get(cookie: bytes, status: bytes = b"200 OK", extra: bytes = b"") -> object:
    request = (b"GET /me HTTP/1.1\r\nHost: a.example\r\nCookie: " + cookie + b"\r\n" + extra
               + b"\r\n")
    answer = b"HTTP/1.1 " + status + b"\r\nContent-Length: 0\r\n\r\n"
    return talk(("c", request), ("s", answer), port=80).write()


LOGIN, SESSION = "LOGIN_COOKIE_IN_CLEARTEXT", "SESSION_COOKIE_IN_CLEARTEXT"


@pytest.mark.parametrize(("cookie", "status", "expected"), [
    (b"wordpress_logged_in_ab12=bob%7C1466154115%7CCanary", b"200 OK", {LOGIN: "exploitable"}),
    (b"a=1; .ASPXAUTH=0123456789ABCDEF0123", b"302 Found", {LOGIN: "exploitable"}),
    (b".ASPXAUTH=0123456789ABCDEF0123", b"403 Forbidden", {SESSION: "unproven"}),
    (b"PHPSESSID=0123456789abcdef0123", b"200 OK", {SESSION: "unproven"}),
    (b"PHPSESSID=deleted", b"200 OK", {}), (b"_ga=GA1.2.1234567890.12345678", b"200 OK", {}),
    (b"wordpress_test_cookie=WP+Cookie+check+1", b"200 OK", {})])
def test_cookies_of_a_session_in_the_clear(tmp_path, cookie, status, expected) -> None:
    assert classes(scan(tmp_path, get(cookie, status))) == expected


@pytest.mark.parametrize(("name", "reason"), [
    (b"X-Form-Token", "TOKEN_BESIDE_A_COOKIE"),
    (b"X-Access-Token", "CREDENTIAL_FIELD_IN_CLEARTEXT_MESSAGE")])
def test_token_that_travels_beside_a_cookie(tmp_path, name, reason) -> None:
    extra = name + b": " + b"c2Vzc2lvbg" * 4 + b"\r\n"
    assert reasons(scan(tmp_path, get(b"theme=dark", extra=extra))) == {reason}


@pytest.mark.parametrize(("kind", "info", "reason"), [
    (254, 0x0109, "WIFI_NETWORK_ACCEPTS_TKIP_RC4"), (2, 0x0109, "WIFI_NETWORK_ACCEPTS_TKIP_RC4"),
    (2, 0x010A, None), (2, 0x0108, None), (1, 0x0000, "WIFI_NETWORK_USES_WEP_RC4")])
def test_handshake_names_the_cipher_without_a_beacon(tmp_path, kind, info, reason) -> None:
    body = bytes([kind]) + info.to_bytes(2, "big") + bytes(92)
    frame = (bytes.fromhex("020000000002020000000001888e") + b"\x01\x03"
             + len(body).to_bytes(2, "big") + body)
    found = reasons(scan(tmp_path, raw_pcap([frame], 1)))
    assert found == ({reason} if reason else set())


@pytest.mark.parametrize(("field", "status", "refused"), [
    (b"password", b"405 Not Allowed", True), (b"password", b"302 Found", False),
    (b"password", b"500 Error", False), (b"access_token", b"404 Not Found", False)])
def test_a_password_sent_to_a_page_that_takes_no_login(tmp_path, field, status, refused) -> None:
    form = field + b"=Canary77Canary77"
    request = (b"POST /login HTTP/1.1\r\nHost: a.example\r\nContent-Type: application/x-www-form-"
               b"urlencoded\r\nContent-Length: %d\r\n\r\n" % len(form)) + form
    answer = b"HTTP/1.1 " + status + b"\r\nContent-Length: 0\r\n\r\n"
    found = reasons(scan(tmp_path, talk(("c", request), ("s", answer), port=80).write()))
    assert ("PASSWORD_REFUSED_BY_SERVER" in found) is refused
    assert ("CREDENTIAL_FIELD_IN_CLEARTEXT_MESSAGE" in found) is not refused


@pytest.mark.parametrize(("answer", "expected"), [
    (b"230 in\r\n", "exploitable"), (b"HTTP/1.1 200 OK\r\n\r\nOK", "unproven"),
    (b"", "unproven"), (b"220 x\r\n331 y\r\n230 z\r\n", "exploitable"),
    (b"@time=1 :irc.a.example 001 bob :Welcome\r\n", "exploitable")])
def test_a_login_counts_only_when_its_server_answers(tmp_path, answer, expected) -> None:
    said = [("c", b"USER bob\r\nPASS Canary77\r\n")] + ([("s", answer)] if answer else [])
    found = classes(scan(tmp_path, talk(*said, port=21).write()))
    assert found == {"FTP_OR_POP3_PASS_COMMAND": expected}


@pytest.mark.parametrize("answered", [True, False])
def test_a_form_password_without_an_answer(tmp_path, answered) -> None:
    form = b"password=Canary77Canary77"
    request = (b"POST /login HTTP/1.1\r\nHost: a.example\r\nContent-Type: application/x-www-form-"
               b"urlencoded\r\nContent-Length: %d\r\n\r\n" % len(form)) + form
    answer = [("s", b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n")] if answered else []
    found = classes(scan(tmp_path, talk(("c", request), *answer, port=80).write()))
    assert found == {"CREDENTIAL_FIELD_IN_CLEARTEXT_MESSAGE":
                     "exploitable" if answered else "unproven"}


def test_telnet_password_beside_its_label_in_the_client_data(tmp_path) -> None:
    said = talk(("c", b"login: admin\r\nPassword: Canary77\r\nls\r\n"), ("s", b"ok\r\n"), port=23)
    assert classes(scan(tmp_path, said.write())) == {"TELNET_PASSWORD_TYPED_CLEARTEXT": "unproven"}


@pytest.mark.parametrize(("suite", "found"), [(2, True), (4, False)])
def test_cipher_list_inside_the_third_handshake_message(tmp_path, suite, found) -> None:
    element = (b"\x00\x50\xf2\x01\x01\x00\x00\x50\xf2\x04\x02\x00\x00\x50\xf2\x04\x00\x50\xf2"
               + bytes([suite]) + b"\x01\x00\x00\x50\xf2\x02")
    data = b"\xdd" + bytes([len(element)]) + element
    body = b"\xfe\x01\xca" + bytes(90) + len(data).to_bytes(2, "big") + data
    frame = (bytes.fromhex("020000000002020000000001888e") + b"\x01\x03"
             + len(body).to_bytes(2, "big") + body)
    assert ("WIFI_NETWORK_ACCEPTS_TKIP_RC4" in reasons(scan(tmp_path, raw_pcap([frame], 1)))) is found


@pytest.mark.parametrize(("chosen", "found"), [(b"\0\x05", True), (b"\0\0", False)])
def test_a_suite_the_client_never_offered_is_no_session(tmp_path, chosen, found) -> None:
    hello = b"\x03\x03" + b"c" * 32 + b"\0" + b"\0\x04\0\x05\0\x2f" + b"\x01\0"
    sent = b"\x16\x03\x01" + (len(hello) + 4).to_bytes(2, "big") + b"\x01\0" + (
        len(hello).to_bytes(2, "big") + hello)
    answer = b"\x16\x03\x03\0\x2a\x02\0\0\x26\x03\x03" + b"s" * 32 + b"\0" + chosen + b"\0"
    seen = reasons(scan(tmp_path, talk(("c", sent), ("s", answer), port=443).write()))
    assert any(r.startswith("WEAK_CIPHER") for r in seen) is found
