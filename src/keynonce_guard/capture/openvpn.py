"""The TLS handshake that OpenVPN carries in its control channel.

A control packet holds: opcode, session id, an optional HMAC with a replay counter (tls-auth), the
acknowledged packet ids, its own id and a piece of the TLS stream. With tls-crypt the piece is
encrypted and nothing is reported.
"""

from __future__ import annotations

from collections.abc import Iterable

from .reader import TcpSegment, UdpDatagram
from .reassembly import Connection, reassemble

CONTROL = 4  # P_CONTROL_V1
OPENINGS = (1, 2, 7, 8, 10)
HMAC_SIZES = (0, 20, 32, 64, 16, 28, 48)
MAX_PACKETS = 100_000


def _piece(data: bytes, hmac: int) -> tuple[int, bytes] | None:
    """(packet id, TLS bytes) of a control packet for one size of HMAC."""
    pos = 9 + (hmac + 8 if hmac else 0)
    if len(data) <= pos or data[pos] > 8:
        return None
    pos += 1 + data[pos] * 4 + (8 if data[pos] else 0)
    if len(data) <= pos + 4:
        return None
    return int.from_bytes(data[pos : pos + 4], "big"), data[pos + 4 :]


def _hmac_size(data: bytes) -> int | None:
    for size in HMAC_SIZES:
        piece = _piece(data, size)
        if piece and piece[0] < 64 and piece[1][:2] == b"\x16\x03" and piece[1][5:6] in (
                b"\x01", b"\x02"):
            return size
    return None


def control_channel(datagrams: list[UdpDatagram], max_bytes: int) -> list[Connection]:
    """TLS connections rebuilt from control packets; found by content, not by port."""
    streams: dict[tuple, dict[int, tuple[UdpDatagram, bytes]]] = {}
    sizes: dict[frozenset, int] = {}
    order: list[tuple] = []
    for item in [d for d in datagrams if d.payload[:1] and d.payload[0] >> 3 == CONTROL][
            :MAX_PACKETS]:
        ends = frozenset({(item.src, item.sport), (item.dst, item.dport)})
        if ends not in sizes:
            size = _hmac_size(item.payload)
            if size is None:
                continue
            sizes[ends] = size
        piece = _piece(item.payload, sizes[ends])
        if piece is None:
            continue
        key = (item.file, item.src, item.sport, item.dst, item.dport, item.payload[1:9])
        if key not in streams:
            streams[key] = {}
            order.append(key)
        streams[key].setdefault(piece[0], (item, piece[1]))
    return join_pieces((streams[key] for key in order), max_bytes)


def join_pieces(streams: Iterable[dict[int, tuple[UdpDatagram, bytes]]],
                max_bytes: int) -> list[Connection]:
    """Numbered pieces of a stream, one dict per direction, as ordinary connections."""
    segments = []
    for pieces in streams:
        position = 1
        expected = min(pieces)
        for number in sorted(pieces):
            if number != expected:
                break  # a lost packet: what follows cannot be placed
            item, data = pieces[number]
            segments.append(TcpSegment(item.file, item.frame, item.ts, item.src, item.sport,
                                       item.dst, item.dport, position, 0x10, data))
            position += len(data)
            expected += 1
    segments.sort(key=lambda s: (s.file, s.frame))
    return reassemble(segments, max_bytes)


def framed_packets(conn: Connection) -> list[UdpDatagram]:
    """OpenVPN over TCP: each packet has a length of two bytes in front."""
    found = []
    ends = ((conn.to_server, conn.client, conn.server), (conn.to_client, conn.server, conn.client))
    for half, source, target in ends:
        data = bytes(half.data[:65536])
        if len(data) < 16 or data[2] >> 3 not in OPENINGS \
                or not 14 <= int.from_bytes(data[:2], "big") <= 1200:
            return []
        pos = 0
        while pos + 2 <= len(data):
            size = int.from_bytes(data[pos : pos + 2], "big")
            if not size or pos + 2 + size > len(data):
                break
            found.append(UdpDatagram(conn.file, half.frame_at(pos), half.time_at(pos), *source,
                                     *target, data[pos + 2 : pos + 2 + size]))
            pos += 2 + size
    return found
