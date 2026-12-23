"""EAP (RFC 3748), the logon of enterprise Wi-Fi, wired 802.1X and VPN, inside EAPOL or RADIUS.

EAP-TLS, TTLS, PEAP and FAST carry an ordinary TLS handshake in pieces; it is joined and judged like
any other. Methods that run outside such a tunnel show a hash that can be guessed.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

from .keyexchange import WeakExchange
from .reader import LinkMessage, TcpSegment, UdpDatagram
from .reassembly import Connection, reassemble

RADIUS_PORTS = {1812, 1645}
TLS_METHODS = {13: "EAP-TLS", 21: "EAP-TTLS", 25: "PEAP", 43: "EAP-FAST"}
START, HAS_LENGTH = 0x20, 0x80
EAP_MESSAGE, CALLING_STATION = 79, 31


@dataclass(frozen=True)
class _Message:
    file: str
    frame: int
    ts: float
    peer: tuple[str, int]  # who logs on, or the access point that speaks for them
    server: tuple[str, int]
    station: bytes
    data: bytes = field(repr=False)


def _radius_messages(datagrams: list[UdpDatagram]) -> Iterator[_Message]:
    for item in datagrams:
        data = item.payload
        ends = (item.src, item.sport), (item.dst, item.dport)
        if len(data) < 20 or data[0] not in (1, 2, 3, 11):
            continue
        peer, server = ends if data[0] == 1 else ends[::-1]
        size = int.from_bytes(data[2:4], "big")
        if server[1] not in RADIUS_PORTS or not 20 <= size <= len(data):
            continue
        at, message, station = 20, b"", b""
        while at + 2 <= size and 2 <= data[at + 1] <= size - at:
            value = data[at + 2 : at + data[at + 1]]
            if data[at] == EAP_MESSAGE:
                message += value
            elif data[at] == CALLING_STATION:
                station = value
            at += data[at + 1]
        if message:
            yield _Message(item.file, item.frame, item.ts, peer, server, station, message)


def _lan_messages(messages: list[LinkMessage]) -> Iterator[_Message]:
    for item in messages:
        if item.kind == "eapol" and len(item.payload) > 8 and item.payload[1] == 0:
            ends = (item.src, 0), (item.dst, 0)
            peer, server = ends if item.payload[4] == 2 else ends[::-1]
            yield _Message(item.file, item.frame, item.ts, peer, (server[0], 0), b"",
                           item.payload[4:])


def analyze_eap(datagrams: list[UdpDatagram], messages: list[LinkMessage],
                max_bytes: int) -> tuple[list[Connection], list[WeakExchange]]:
    weak: list[WeakExchange] = []
    sessions: list[list[TcpSegment]] = []
    current: dict[tuple, dict] = {}
    for item in [*_radius_messages(datagrams), *_lan_messages(messages)]:
        code, size = item.data[0], int.from_bytes(item.data[2:4], "big")
        if code not in (1, 2) or not 6 <= size <= len(item.data):
            continue
        method, body = item.data[4], item.data[5:size]
        reason = _open_method(code, method, body)
        if reason:
            server = f"{item.server[0]}:{item.server[1]}"
            weak.append(WeakExchange(
                protocol="eap", reason=reason[0], server=server, file=item.file, frame=item.frame,
                flow=f"{item.peer[0]}:{item.peer[1]}->{server}", confirmed=reason[1]))
        if method not in TLS_METHODS:
            continue
        # An access point uses a new port for a new request at times; the station stays the same.
        key = (item.file, item.peer[0], item.server, item.station)
        state = current.get(key)
        if code == 1 and body[0] & START or state is None:
            state = current[key] = {"at": [1, 1], "seen": set(), "segments": [], "peer": item.peer}
            sessions.append(state["segments"])
        piece = body[5 if body[0] & HAS_LENGTH else 1 :]
        if not piece or (code, item.data[1], piece) in state["seen"]:  # sent again
            continue
        state["seen"].add((code, item.data[1], piece))
        source, target = ((state["peer"], item.server) if code == 2
                          else (item.server, state["peer"]))
        state["segments"].append(TcpSegment(item.file, item.frame, item.ts, *source, *target,
                                            state["at"][code - 1], 0x10, piece))
        state["at"][code - 1] += len(piece)
    return [conn for segments in sessions for conn in reassemble(segments, max_bytes)], weak


def _open_method(code: int, method: int, body: bytes) -> tuple[str, bool] | None:
    if code != 2:
        return None
    if method == 4 and body[:1] == b"\x10":
        return "EAP_MD5_RESPONSE_OPEN_TO_GUESSING", False
    if method == 17 and body[:3] == b"\x01\0\x18":  # Cisco LEAP: MS-CHAP version 1
        return "EAP_LEAP_RESPONSE_DES", True
    if method == 26 and len(body) > 5 and body[0] == 2 and body[4] == 49:
        return "MS_CHAP_RESPONSE_DES", True
    return None
