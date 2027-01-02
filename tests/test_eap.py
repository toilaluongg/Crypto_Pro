"""Enterprise Wi-Fi and 802.1X logons: TLS in pieces inside EAP, over RADIUS or the LAN."""

from __future__ import annotations

import ssl
import struct

import pytest
from test_foreign_captures import A, B, contexts, raw_pcap, reasons, scan, udp

__all__ = ["contexts"]  # the fixture
STATION, SWITCH = b"\2\0\0\0\0\1", b"\2\0\0\0\0\2"


def flights(contexts: tuple[ssl.SSLContext, ssl.SSLContext]) -> list[tuple[int, bytes]]:
    """(EAP code, TLS bytes) of a real handshake: the peer is the client and answers with 2."""
    pipes = [(ssl.MemoryBIO(), ssl.MemoryBIO()) for _ in contexts]
    ends = [c.wrap_bio(*p, server_side=bool(n)) for n, (c, p) in enumerate(zip(contexts, pipes,
                                                                             strict=True))]
    out = []
    for turn in (0, 1, 0, 1):
        try:
            ends[turn].do_handshake()
        except ssl.SSLWantReadError:
            pass
        sent = pipes[turn][1].read()
        pipes[1 - turn][0].write(sent)
        out.append((1 if turn else 2, sent))
    return out


def eap(code: int, number: int, method: int, body: bytes) -> bytes:
    return struct.pack(">BBHB", code, number, 5 + len(body), method) + body


def messages(contexts, method: int = 25) -> list[tuple[int, bytes]]:
    out, number = [(1, eap(1, 1, method, b"\x20"))], 1
    for code, data in flights(contexts):
        pieces = [data[i : i + 700] for i in range(0, len(data), 700)]
        for n, piece in enumerate(pieces):
            number += code == 1
            head = b"\xc0" + len(data).to_bytes(4, "big") if n == 0 and len(pieces) > 1 else (
                b"\x40" if n + 1 < len(pieces) else b"\0")
            out.append((code, eap(code, number, method, head + piece)))
            if n + 1 < len(pieces):  # the other end acknowledges a piece with an empty message
                number += code == 2
                out.append((3 - code, eap(3 - code, number, method, b"\0")))
    return out


def radius(code: int, message: bytes) -> bytes:
    body = b"".join(bytes([79, len(p) + 2]) + p for p in (
        message[i : i + 253] for i in range(0, len(message), 253)))
    body += b"\x50\x12" + bytes(16)
    packet = bytes([1 if code == 2 else 11, 7]) + (20 + len(body)).to_bytes(2, "big") + bytes(16)
    ends = (A, 40000, B, 1812) if code == 2 else (B, 1812, A, 40000)
    return udp(*ends, packet + body)


def lan(code: int, message: bytes) -> bytes:
    ends = (SWITCH, STATION) if code == 2 else (STATION, SWITCH)
    return b"".join(ends) + b"\x88\x8e\1\0" + len(message).to_bytes(2, "big") + message


@pytest.mark.parametrize("method", [13, 21, 25])
@pytest.mark.parametrize(("carry", "linktype"), [(radius, 101), (lan, 1)])
def test_tls_inside_eap_is_judged(tmp_path, contexts, method, carry, linktype) -> None:
    packets = [carry(*m) for m in messages(contexts, method)]
    doubled = [p for packet in packets for p in (packet, packet)]  # retransmissions
    for sent in (packets, doubled):
        result = scan(tmp_path, raw_pcap(sent, linktype), "a.pcap")
        assert result.stats.tls_sessions == 1
        assert "NO_FORWARD_SECRECY_RSA_KEY_TRANSPORT" in reasons(result)


@pytest.mark.parametrize(("method", "body", "expected"), [
    (4, b"\x10" + b"h" * 16, {"EAP_MD5_RESPONSE_OPEN_TO_GUESSING"}),
    (17, b"\1\0\x18" + b"r" * 24 + b"bob", {"EAP_LEAP_RESPONSE_DES"}),
    (26, b"\2\1\0\x36\x31" + b"r" * 49 + b"bob", {"MS_CHAP_RESPONSE_DES"}),
    (1, b"bob", set()),
    (52, b"\1" + b"p" * 40, set()),  # EAP-PWD
])
def test_methods_outside_a_tunnel(tmp_path, method, body, expected) -> None:
    for carry, linktype in ((radius, 101), (lan, 1)):
        packets = [carry(1, eap(1, 1, method, b"\x10" + bytes(16))), carry(2, eap(2, 1, method, body))]
        assert reasons(scan(tmp_path, raw_pcap(packets, linktype), "a.pcap")) == expected


@pytest.mark.parametrize("cut", range(0, 30, 4))
def test_damaged_eap(tmp_path, cut) -> None:
    whole = eap(2, 1, 25, b"\x80\0\0\0\x20" + bytes(20))[:cut]
    for carry, linktype in ((radius, 101), (lan, 1)):
        scan(tmp_path, raw_pcap([carry(2, whole)], linktype), "a.pcap")
