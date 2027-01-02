"""Values that look like a leaked secret or weak key in real traffic but are not one.

Each case comes from reading a random samples of capture findings that were called exploitable.
"""
from __future__ import annotations

import base64
import json

import pytest
from test_foreign_captures import reasons, scan, talk

P512 = 2**512 - 569  # the largest prime below 2**512


def exchange(request: str, answer: str = "", port: int = 80) -> bytes:
    reply = f"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n{answer}\r\n"
    return talk(("c", request.encode()), ("s", reply.encode()), port=port).write()


def get(path: str, header: str = "") -> str:
    return f"GET {path} HTTP/1.1\r\nHost: a.example\r\n{header}\r\n"


def jwt(claims: dict) -> str:
    parts = (json.dumps(x).encode() for x in ({"alg": "HS256", "typ": "JWT"}, claims))
    return ".".join(base64.urlsafe_b64encode(p).decode().rstrip("=") for p in parts) + "." + "A" * 43


@pytest.mark.parametrize(("path", "found"), [
    ("/ad?p=11&aid=502959", False), ("/dis?p=23735&cb=38841000285", False),
    (f"/kx?p={2**512 - 1}&g=2", False), (f"/kx?p={P512}&g=2", True),
    (f"/kx?p={2**2203 - 1}&g=2", False)])
def test_only_a_real_modulus_is_a_diffie_hellman_prime(tmp_path, path, found) -> None:
    assert ("DH_PRIME_BELOW_2048" in reasons(scan(tmp_path, exchange(get(path))))) is found






def test_value_called_key_in_a_url_is_a_question(tmp_path) -> None:
    found = reasons(scan(tmp_path, exchange(get("/?key=" + "0a1b2c3d" * 8))))
    assert "VALUE_NAMED_KEY_IN_URL" in found
    assert not any(r.startswith("RAW_SYMMETRIC_KEY") for r in found)






FTP = (("s", b"220 hi\r\n"), ("c", b"USER bob\r\n"), ("s", b"331 pw\r\n"), ("c", b"PASS Canary1\r\n"))
SMTP = (("s", b"220 hi\r\n"), ("c", b"AUTH LOGIN\r\n"), ("s", b"334 VXNlcg==\r\n"),
        ("c", b"Ym9iYm9i\r\n"), ("s", b"334 UGFzcw==\r\n"), ("c", b"Q2FuYXJ5MQ==\r\n"))
BASIC = (("c", b"GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Basic Ym9iOkNhbmFyeQ==\r\n\r\n"),)
IMAP = (("s", b"* OK hi\r\n"), ("c", b"a1 LOGIN bob Canary1\r\n"))
SOCKS = (("c", b"\x05\x01\x02"), ("s", b"\x05\x02"), ("c", b"\x01\x03bob\x06Canary"))








PEM_LINE = b"Q2FuYXJ5" * 8


@pytest.mark.parametrize(("body", "found"), [
    (b"-----BEGIN RSA PRIVATE KEY-----\n" + PEM_LINE + b"\n", True),
    (b'{"pem": "-----BEGIN PRIVATE KEY-----\\n' + PEM_LINE + b'\\n"}', True),
    (b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n"
     + PEM_LINE, True),
    ((b'var a="-----BEGIN RSA PRIVATE KEY-----\\n";return a+=this.wordwrap(this.getKey())+"\\n",'
     b'a+="-----END RSA PRIVATE KEY-----"'), False)])
def test_pem_header_in_program_code(tmp_path, body, found) -> None:
    reply = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
    result = scan(tmp_path, talk(("c", b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n"), ("s", reply), port=80).write())
    assert any(r.startswith("PRIVATE_KEY_PEM") for r in reasons(result)) is found






