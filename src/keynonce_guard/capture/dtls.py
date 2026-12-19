"""DTLS (UDP) handshake metadata dissector; produces TlsSession objects for shared TLS policy."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import replace

from .reader import UdpDatagram
from .reassembly import Connection
from .tls import (
    HS_CERTIFICATE,
    HS_CLIENT_HELLO,
    HS_SERVER_HELLO,
    HS_SERVER_KEY_EXCHANGE,
    Cursor,
    Malformed,
    parse_certificates,
    parse_client_hello,
    parse_server_hello,
    parse_server_key_exchange,
    suite_info,
)
from .tls_session import TlsSession

# 0x0100 is OpenSSL's pre-RFC "DTLS1_BAD_VER" (Cisco AnyConnect era), weaker than DTLS 1.0.
DTLS_TO_TLS = {0x0100: 0x0301, 0xFEFF: 0x0302, 0xFEFD: 0x0303, 0xFEFC: 0x0304}
DTLS_NAMES = {0x0100: "DTLS-BAD-VER", 0xFEFF: "DTLS1.0", 0xFEFD: "DTLS1.2", 0xFEFC: "DTLS1.3"}


def looks_like_dtls(payload: bytes) -> bool:
    return (
        len(payload) >= 13
        and payload[0] in (20, 21, 22, 23, 25)
        and int.from_bytes(payload[1:3], "big") in DTLS_TO_TLS
        and payload[3:5] == b"\x00\x00"  # epoch 0: handshake starts in cleartext
    ) or (
        len(payload) >= 13
        and payload[0] in (20, 21, 22, 23, 25)
        and payload[1] == 0xFE
        and payload[2] in (0xFF, 0xFD, 0xFC)
    )


def _records(payload: bytes):
    pos = 0
    while pos + 13 <= len(payload):
        content_type = payload[pos]
        version = int.from_bytes(payload[pos + 1 : pos + 3], "big")
        epoch = int.from_bytes(payload[pos + 3 : pos + 5], "big")
        length = int.from_bytes(payload[pos + 11 : pos + 13], "big")
        if pos + 13 + length > len(payload) or version not in DTLS_TO_TLS:
            return
        yield content_type, version, epoch, payload[pos + 13 : pos + 13 + length]
        pos += 13 + length


def _strip_cookie(body: bytes) -> bytes:
    cursor = Cursor(body)
    head = cursor.take(34)
    session_id = cursor.vec(1)
    cursor.vec(1)  # cookie
    rest = body[cursor.pos :]
    version = int.from_bytes(head[:2], "big")
    head = DTLS_TO_TLS.get(version, version).to_bytes(2, "big") + head[2:]
    return head + bytes([len(session_id)]) + session_id + rest


def analyze_dtls(datagrams: list[UdpDatagram]) -> list[TlsSession]:
    flows: dict[frozenset, list[UdpDatagram]] = defaultdict(list)
    for item in datagrams:
        if looks_like_dtls(item.payload):
            flows[frozenset({(item.src, item.sport), (item.dst, item.dport)})].append(item)
    sessions: list[TlsSession] = []
    for index, items in enumerate(flows.values(), 1):
        first = items[0]
        conn = Connection(first.file, 10_000 + index, (first.src, first.sport),
                          (first.dst, first.dport), first.ts)
        session = TlsSession(conn, decrypt_status="unsupported")
        session.protocol = "DTLS"
        fragments: dict[tuple[str, int], dict[int, bytes]] = defaultdict(dict)
        totals: dict[tuple[str, int], tuple[int, int, int]] = {}
        client_ep = (first.src, first.sport)
        for item in items:
            direction = "c" if (item.src, item.sport) == client_ep else "s"
            for content_type, version, epoch, body in _records(item.payload):
                if content_type != 22 or epoch != 0 or len(body) < 12:
                    continue
                msg_type = body[0]
                length = int.from_bytes(body[1:4], "big")
                seq = int.from_bytes(body[4:6], "big")
                frag_off = int.from_bytes(body[6:9], "big")
                frag_len = int.from_bytes(body[9:12], "big")
                fragment = body[12 : 12 + frag_len]
                key = (direction, seq)
                fragments[key][frag_off] = fragment
                totals[key] = (msg_type, length, item.frame)
                session.dtls_version = version
        for key, (msg_type, length, frame) in totals.items():
            data = bytearray()
            for offset in sorted(fragments[key]):
                if offset > len(data):
                    break
                data[offset:] = fragments[key][offset]
            if len(data) < length:
                continue
            body = bytes(data[:length])
            try:
                if msg_type == HS_CLIENT_HELLO and key[0] == "c" and not session.client_hello:
                    hello = parse_client_hello(_strip_cookie(body))
                    hello.supported_versions = [DTLS_TO_TLS.get(v, v)
                                                for v in hello.supported_versions]
                    session.client_hello, session.client_hello_frame = hello, frame
                elif msg_type == HS_SERVER_HELLO and key[0] == "s" and not session.server_hello:
                    hello = parse_server_hello(body)
                    hello = replace(
                        hello,
                        legacy_version=DTLS_TO_TLS.get(hello.legacy_version, hello.legacy_version),
                        selected_version=DTLS_TO_TLS.get(hello.selected_version or 0)
                        if hello.selected_version else None,
                    )
                    session.server_hello, session.server_hello_frame = hello, frame
                elif msg_type == HS_CERTIFICATE and key[0] == "s":
                    session.certificates = parse_certificates(body, tls13=False)
                    session.certificate_frame = frame
                elif msg_type == HS_SERVER_KEY_EXCHANGE and session.server_hello:
                    kx = suite_info(session.server_hello.suite).kx
                    session.server_key_exchange = parse_server_key_exchange(body, kx)
                    session.ske_frame = frame
            except Malformed:
                continue
        if session.server_hello is not None:
            sessions.append(session)
    return sessions
