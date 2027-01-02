"""The TLS session that Remote Desktop carries over UDP, version 2 of the transport.

Layout from [MS-RDPEUDP2] 2.2.1: a prefix byte that is swapped with the eighth byte on the wire, a
header of flags, the optional blocks that the flags announce, then a channel sequence number and a
piece of the TLS stream. Version 1 of the transport ([MS-RDPEUDP]) is not read.
"""

from __future__ import annotations

from .openvpn import join_pieces
from .reader import UdpDatagram
from .reassembly import Connection

ACK, DATA, ACK_VECTOR, ACK_OF_ACKS, OVERHEAD, DELAY = 0x001, 0x004, 0x008, 0x010, 0x040, 0x100
MAX_PACKETS = 100_000


def _piece(raw: bytes) -> tuple[int, bytes] | None:
    """(channel sequence number, TLS bytes) of a data packet."""
    if len(raw) < 12:
        return None
    data = raw[7:8] + raw[1:7] + raw[:1] + raw[8:]
    flags = int.from_bytes(data[1:3], "little") & 0xFFF
    if data[0] & 1 or data[0] >> 1 & 15 or not flags & DATA:  # another type is a dummy packet
        return None
    pos = 3
    if flags & ACK:
        if len(data) <= pos + 6:
            return None
        pos += 7 + (data[pos + 6] & 15)
    pos += (1 if flags & OVERHEAD else 0) + (3 if flags & DELAY else 0)
    pos += 2 if flags & ACK_OF_ACKS else 0
    pos += 2  # data sequence number
    if flags & ACK_VECTOR:
        if len(data) <= pos + 2:
            return None
        size = data[pos + 2]
        pos += 3 + (size & 127) + (3 if size & 128 else 0)
    if len(data) <= pos + 2:
        return None
    return int.from_bytes(data[pos : pos + 2], "little"), data[pos + 2 :]


def rdp_over_udp(datagrams: list[UdpDatagram], max_bytes: int) -> list[Connection]:
    """TLS connections found by content: an end counts once a piece of it opens with a hello."""
    streams: dict[tuple, dict[int, tuple[UdpDatagram, bytes]]] = {}
    for item in datagrams[:MAX_PACKETS]:
        piece = _piece(item.payload)
        if piece is None:
            continue
        key = (item.file, item.src, item.sport, item.dst, item.dport)
        if key not in streams:
            if piece[1][:2] != b"\x16\x03" or piece[1][5:6] not in (b"\x01", b"\x02"):
                continue
            streams[key] = {}
        streams[key].setdefault(piece[0], (item, piece[1]))
    return join_pieces(streams.values(), max_bytes)
