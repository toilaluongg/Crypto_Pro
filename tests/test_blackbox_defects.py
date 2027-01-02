"""Defects that the black-box rounds and the damaged copies of real captures brought to light."""

from __future__ import annotations

import struct

import dpkt
import pytest
from test_foreign_captures import (  # noqa: F401 - contexts is a fixture
    NOW,
    A,
    B,
    contexts,
    raw_pcap,
    reasons,
    scan,
    talk,
    udp,
)

from keynonce_guard.capture.tls import SUITES, suite_info
from lab.securevault.net import Capture, TcpConnection, TlsChannel, _ip

SNMP = udp(A, 50000, B, 161, b"\x30\x0d\2\1\0\4\6Canary\xa0\0")


class Swapped:
    """A TCP connection whose opener speaks the server side of TLS."""

    def __init__(self, conn: TcpConnection) -> None:
        self.conn = conn

    def send(self, side: str, data: bytes) -> None:
        self.conn.send("s" if side == "c" else "c", data)

    def __getattr__(self, name: str):
        return getattr(self.conn, name)


def test_tls_server_that_opened_the_connection(tmp_path, contexts) -> None:  # noqa: F811
    out = Capture(NOW)
    TlsChannel(Swapped(TcpConnection(out, A, 40101, B, 4444, 11)), *contexts)
    result = scan(tmp_path, out.write())
    assert result.stats.tls_sessions == 1
    assert "NO_FORWARD_SECRECY_RSA_KEY_TRANSPORT" in reasons(result)
    assert {f.evidence["server"] for f in result.findings if f.rule_id == "K07.1"} == {f"{A}:40101"}


@pytest.mark.parametrize(("code", "kx", "cipher", "export", "size"), [
    (0x0007, "RSA", "IDEA", False, 16), (0x0013, "DHE", "3DES", False, 16),
    (0xC003, "ECDH", "3DES", False, 16), (0x0014, "DHE", "DES", True, 16),
    (0x0062, "RSA", "DES", True, 16), (0xC02F, "ECDHE", "AES-GCM", False, 16),
    (0xC030, "ECDHE", "AES-GCM", False, 32), (0x1303, "TLS13", "CHACHA20", False, 32),
    (0xCCA8, "ECDHE", "CHACHA20", False, 32), (0xCC13, "ECDHE", "CHACHA20-DRAFT", False, 16),
    (0x00A8, "PSK", "AES-GCM", False, 16), (0xC0B4, "TLS13", "NULL", False, 16),
    (0x0018, "ANON", "RC4", False, 16), (0x7777, "UNKNOWN", "UNKNOWN", False, 16)])
def test_every_registered_suite_is_known(code, kx, cipher, export, size) -> None:
    suite = suite_info(code)
    assert (suite.kx, suite.cipher, suite.export, suite.key_len) == (kx, cipher, export, size)
    assert len(SUITES) > 390








@pytest.mark.parametrize("exchange", [5, 32])
def test_ikev1_seen_only_after_phase_one(tmp_path, exchange) -> None:
    message = b"I" * 8 + b"R" * 8 + bytes([8, 0x10, exchange, 1]) + b"\1\2\3\4" + b"\0\0\0\x2c"
    result = scan(tmp_path, raw_pcap([udp(A, 500, B, 500, message + b"x" * 16)]), "a.pcap")
    assert reasons(result) == {"IKEV1_DEPRECATED_RFC9395"}


def test_dns_over_tcp_cut_inside_a_record(tmp_path) -> None:
    answer = b"\0\1\x80\0\0\0\0\1\0\0\0\0\1x\0\0\x30\0\1\0"
    out = talk(("c", b"\0\1x"), ("s", len(answer).to_bytes(2, "big") + answer), port=53)
    assert scan(tmp_path, out.write()).stats.unread == []


def test_old_dns_signature_record(tmp_path) -> None:
    record = b"\0\0\x18\0\1\0\0\0\0\0\x14\0\0\5" + bytes(17)
    answer = b"\0\1\x80\0\0\0\0\1\0\0\0\0" + record
    result = scan(tmp_path, raw_pcap([udp(B, 53, A, 4000, answer)]), "a.pcap")
    assert reasons(result) == {"DNSSEC_SIGNED_WITH_RSASHA1"}


def test_pcapng_interface_with_an_empty_option(tmp_path) -> None:
    def block(kind: int, body: bytes) -> bytes:
        size = struct.pack("<I", len(body) + 12)
        return struct.pack("<I", kind) + size + body + size

    data = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(
        1, struct.pack("<HHI", 101, 0, 0) + struct.pack("<HHHH", 9, 0, 0, 0))
    assert scan(tmp_path, data).findings == []


def _cut(kind: str, body: bytes, mtu: int = 64) -> list[bytes]:
    """The IP packets of one UDP message, cut to `mtu` bytes of payload each."""
    pieces = [body[i : i + mtu] for i in range(0, len(body), mtu)]
    out = []
    for i, piece in enumerate(pieces):
        more = i < len(pieces) - 1
        if kind == "4":
            packet = dpkt.ip.IP(src=_ip(B), dst=_ip(A), p=17, ttl=9, id=7, data=piece)
            packet.len, packet.mf, packet.offset = 20 + len(piece), more, i * mtu // 8
            out.append(bytes(packet)[:20] + piece)
        else:
            header = struct.pack(">BBHI", 17, 0, i * mtu | more, 99)
            head = struct.pack(">IHBB", 6 << 28, 8 + len(piece), 44, 64)
            out.append(head + bytes(15) + b"\1" + bytes(15) + b"\2" + header + piece)
    return out


@pytest.mark.parametrize("kind", ["4", "6"])
@pytest.mark.parametrize("keep", ["all", "reversed", "first"])
def test_fragmented_message_is_read_as_far_as_the_capture_holds_it(tmp_path, kind, keep) -> None:
    def record(algorithm: int) -> bytes:
        return b"\1x\0\0\x30\0\x01\0\0\0\x3c\0\x2c\1\1\3" + bytes([algorithm]) + b"k" * 40

    answer = b"\0\1\x80\0\0\0\0\2\0\0\0\0" + record(5) + record(7)
    packets = _cut(kind, struct.pack(">HHHH", 53, 4000, 8 + len(answer), 0) + answer)
    assert len(packets) == 3
    packets = {"all": packets, "reversed": packets[::-1], "first": packets[:1]}[keep]
    result = scan(tmp_path, raw_pcap(packets), "a.pcap")
    expected = {"DNSSEC_SIGNED_WITH_RSASHA1"}
    if keep != "first":
        expected.add("DNSSEC_SIGNED_WITH_RSASHA1_NSEC3_SHA1")
    assert reasons(result) == expected
    assert result.stats.packets == len(packets)


def test_call_back_tool_that_sends_its_program_first(tmp_path, contexts) -> None:  # noqa: F811
    out = Capture(NOW)
    conn = TcpConnection(out, A, 40101, B, 4444, 11)
    for _ in range(300):
        conn.send("c", b"MZ" + bytes(1000))
    TlsChannel(Swapped(conn), *contexts)
    result = scan(tmp_path, out.write())
    assert "NO_FORWARD_SECRECY_RSA_KEY_TRANSPORT" in reasons(result)
    assert {f.evidence["server"] for f in result.findings if f.rule_id == "K07.1"} == {f"{A}:40101"}
