"""Minimal, budgeted TCP stream reassembly (per connection and direction)."""

from __future__ import annotations

import bisect
from dataclasses import dataclass, field

import dpkt

from .reader import TcpSegment

Endpoint = tuple[str, int]


@dataclass
class HalfStream:
    data: bytearray = field(default_factory=bytearray, repr=False)
    offsets: list[int] = field(default_factory=list)
    frames: list[int] = field(default_factory=list)
    times: list[float] = field(default_factory=list)
    gaps: int = 0
    truncated: bool = False

    def frame_at(self, offset: int) -> int:
        if not self.offsets:
            return 1
        index = max(0, bisect.bisect_right(self.offsets, offset) - 1)
        return self.frames[index]

    def time_at(self, offset: int) -> float:
        if not self.offsets:
            return 0.0
        index = max(0, bisect.bisect_right(self.offsets, offset) - 1)
        return self.times[index]


    def head(self, end: int) -> HalfStream:
        count = bisect.bisect_left(self.offsets, end)
        return HalfStream(self.data[:end], self.offsets[:count], self.frames[:count],
                          self.times[:count], self.gaps, self.truncated)

    def tail(self, start: int) -> HalfStream:
        """The stream from an offset on, with its own frame and time index."""
        first = max(0, bisect.bisect_right(self.offsets, start) - 1)
        return HalfStream(self.data[start:], [max(0, o - start) for o in self.offsets[first:]],
                          self.frames[first:], self.times[first:], self.gaps, self.truncated)


@dataclass
class Connection:
    file: str
    index: int
    client: Endpoint
    server: Endpoint
    start_ts: float
    to_server: HalfStream = field(default_factory=HalfStream)
    to_client: HalfStream = field(default_factory=HalfStream)
    # what the capture holds of it: packets from both ends, and the opening handshake
    both_ways: bool = True
    from_start: bool = True
    unseen_acked: bool = False  # an end acknowledged bytes that are not in the capture

    @property
    def flow(self) -> str:
        return f"{self.client[0]}:{self.client[1]}->{self.server[0]}:{self.server[1]}"


def _acknowledges_unseen(items: list[TcpSegment], sender: Endpoint) -> bool:
    """Did the other end confirm bytes of `sender` that the capture never held? The last packets
    of a connection can be lost without leaving a hole in what follows."""
    sent = [s for s in items if (s.src, s.sport) == sender]
    answers = [s for s in items if (s.src, s.sport) != sender and s.ack]
    if not sent or not answers:
        return False
    base = next((s.seq for s in sent if s.syn), min(s.seq for s in sent))
    held = max((s.seq - base) % 2**32 + len(s.payload)
               + bool(s.flags & (dpkt.tcp.TH_SYN | dpkt.tcp.TH_FIN)) for s in sent)
    return any(held < (a.ack_number - base) % 2**32 < 2**31 for a in answers)


def reassemble(segments: list[TcpSegment], max_flow_bytes: int) -> list[Connection]:
    grouped: dict[frozenset[Endpoint], list[TcpSegment]] = {}
    order: list[frozenset[Endpoint]] = []
    for segment in segments:
        key = frozenset({(segment.src, segment.sport), (segment.dst, segment.dport)})
        if key not in grouped:
            grouped[key] = []
            order.append(key)
        grouped[key].append(segment)

    connections: list[Connection] = []
    for index, items in enumerate((part for key in order for part in _by_syn(grouped[key])), 1):
        syn = next((s for s in items if s.syn and not s.ack), None)
        first = syn or items[0]
        client = (first.src, first.sport)
        server = (first.dst, first.dport)
        answer = next((s for s in items if s.syn and s.ack), None)
        if syn is None and answer is not None:
            client, server = (answer.dst, answer.dport), (answer.src, answer.sport)
        elif syn is None and first.sport < first.dport:
            client, server = server, client
        conn = Connection(items[0].file, index, client, server, items[0].ts,
                          both_ways=len({(s.src, s.sport) for s in items}) > 1,
                          from_start=syn is not None or answer is not None)
        for direction, half in ((client, conn.to_server), (server, conn.to_client)):
            _assemble(
                [s for s in items if (s.src, s.sport) == direction], half, max_flow_bytes
            )
        late = syn is None and answer is None and (
            _speaks_as_server(conn.to_server) or _speaks_as_client(conn.to_client))
        # FTPS in active mode, or a reverse connection: the end that opens TCP is the TLS server.
        if late or (_hello(conn.to_server.data) == 2 and _hello(conn.to_client.data) == 1):
            conn.client, conn.server = conn.server, conn.client
            conn.to_server, conn.to_client = conn.to_client, conn.to_server
        conn.unseen_acked = any(_acknowledges_unseen(items, end) for end in (client, server))
        connections.append(conn)
    return connections


# The first bytes tell the ends apart when the capture began after the TCP handshake.
SERVER_WORDS = (b"HTTP/1.", b"220 ", b"220-", b"+OK", b"* OK")
CLIENT_WORDS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"CONNECT ",
                b"EHLO ", b"HELO ", b"USER ")


def _hello(data: bytearray) -> int:
    """1 for a TLS ClientHello, 2 for a ServerHello, 0 for anything else."""
    return data[5] if len(data) > 9 and data[0] == 22 and data[1] == 3 and data[5] in (1, 2) else 0


def _speaks_as_server(half: HalfStream) -> bool:
    return half.data.startswith(SERVER_WORDS) or _hello(half.data) == 2


def _speaks_as_client(half: HalfStream) -> bool:
    return half.data.startswith(CLIENT_WORDS) or _hello(half.data) == 1


def _by_syn(items: list[TcpSegment]) -> list[list[TcpSegment]]:
    """One list per connection: a port pair is used again in a long capture, and the bytes of the
    second connection must not be sorted into the first."""
    parts: list[list[TcpSegment]] = [[]]
    opened: int | None = None
    talked = False
    for segment in items:
        if segment.syn and not segment.ack:
            if talked and segment.seq != opened:
                parts.append([])
                talked = False
            opened = segment.seq
        talked = talked or bool(segment.payload) or segment.syn and segment.ack
        parts[-1].append(segment)
    return parts


def _assemble(segments: list[TcpSegment], half: HalfStream, max_bytes: int) -> None:
    if not segments:
        return
    syn = next((s for s in segments if s.syn), None)
    base = (syn.seq + 1) if syn else min(s.seq for s in segments)
    data_segments = sorted(
        (s for s in segments if s.payload), key=lambda s: ((s.seq - base) % 2**32, s.frame)
    )
    expected = 0
    for segment in data_segments:
        relative = (segment.seq - base) % 2**32
        payload = segment.payload
        if relative + len(payload) <= expected:
            continue  # retransmission
        if relative < expected:
            payload = payload[expected - relative :]
            relative = expected
        elif relative > expected:
            half.gaps += 1
        if len(half.data) + len(payload) > max_bytes:
            half.truncated = True
            return
        half.offsets.append(len(half.data))
        half.frames.append(segment.frame)
        half.times.append(segment.ts)
        half.data.extend(payload)
        expected = relative + len(payload)
