"""Simulated network that records lab traffic as pcapng (project-owned lab only).

Real application and TLS bytes are produced in-process; this module only wraps them in
Ethernet/IPv4/TCP frames with a deterministic simulated clock.
"""

from __future__ import annotations

import io
import ssl
from dataclasses import dataclass, field
from datetime import datetime

import dpkt

MSS = 1400


def _mac(ip: str) -> bytes:
    return b"\x02\x00" + bytes(int(part) for part in ip.split("."))


def _ip(ip: str) -> bytes:
    return bytes(int(part) for part in ip.split("."))


@dataclass
class Capture:
    start: datetime
    frames: list[tuple[float, bytes]] = field(default_factory=list)
    clock: float = 0.0

    def __post_init__(self) -> None:
        self.clock = self.start.timestamp()

    def tick(self, seconds: float = 0.001) -> float:
        self.clock += seconds
        return self.clock

    def write(self) -> bytes:
        buffer = io.BytesIO()
        writer = dpkt.pcapng.Writer(buffer, snaplen=65535, linktype=dpkt.pcap.DLT_EN10MB)
        for ts, frame in self.frames:
            writer.writepkt(frame, ts=ts)
        return buffer.getvalue()


class TcpConnection:
    def __init__(
        self, capture: Capture, client: str, sport: int, server: str, dport: int, isn: int
    ) -> None:
        self.capture = capture
        self.ends = {"c": (client, sport), "s": (server, dport)}
        self.seq = {"c": isn, "s": isn ^ 0x5A5A5A5A}
        self._segment("c", dpkt.tcp.TH_SYN, b"")
        self.seq["c"] += 1
        self._segment("s", dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK, b"")
        self.seq["s"] += 1
        self._segment("c", dpkt.tcp.TH_ACK, b"")

    def _segment(self, side: str, flags: int, payload: bytes) -> None:
        other = "s" if side == "c" else "c"
        (src, sport), (dst, dport) = self.ends[side], self.ends[other]
        tcp = dpkt.tcp.TCP(
            sport=sport, dport=dport, seq=self.seq[side] % 2**32, ack=self.seq[other] % 2**32,
            flags=flags, win=65535, data=payload,
        )
        ip = dpkt.ip.IP(src=_ip(src), dst=_ip(dst), p=dpkt.ip.IP_PROTO_TCP, ttl=64, data=tcp)
        ip.len = len(ip)
        eth = dpkt.ethernet.Ethernet(src=_mac(src), dst=_mac(dst), type=dpkt.ethernet.ETH_TYPE_IP,
                                     data=ip)
        self.capture.frames.append((self.capture.tick(), bytes(eth)))

    def send(self, side: str, payload: bytes) -> None:
        for start in range(0, len(payload), MSS):
            chunk = payload[start : start + MSS]
            self._segment(side, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, chunk)
            self.seq[side] += len(chunk)

    def close(self) -> None:
        self._segment("c", dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK, b"")
        self.seq["c"] += 1
        self._segment("s", dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK, b"")
        self.seq["s"] += 1
        self._segment("c", dpkt.tcp.TH_ACK, b"")


class PlainChannel:
    def __init__(self, conn: TcpConnection) -> None:
        self.conn = conn

    def exchange(self, request: bytes, handler) -> bytes:
        self.conn.send("c", request)
        self.conn.capture.tick(0.004)
        response = handler(request)
        self.conn.send("s", response)
        return response

    def close(self) -> None:
        self.conn.close()


class TlsChannel:
    """Real OpenSSL TLS between two in-memory endpoints; wire bytes go into the capture."""

    def __init__(self, conn: TcpConnection, client_ctx: ssl.SSLContext,
                 server_ctx: ssl.SSLContext) -> None:
        self.conn = conn
        self.c_in, self.c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.s_in, self.s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.client = client_ctx.wrap_bio(self.c_in, self.c_out, server_side=False)
        self.server = server_ctx.wrap_bio(self.s_in, self.s_out, server_side=True)
        self._handshake()

    def _pump(self) -> bool:
        moved = False
        data = self.c_out.read()
        if data:
            self.conn.send("c", data)
            self.s_in.write(data)
            moved = True
        data = self.s_out.read()
        if data:
            self.conn.send("s", data)
            self.c_in.write(data)
            moved = True
        return moved

    def _handshake(self) -> None:
        done_c = done_s = False
        for _ in range(50):
            if not done_c:
                try:
                    self.client.do_handshake()
                    done_c = True
                except ssl.SSLWantReadError:
                    pass
            if not done_s:
                try:
                    self.server.do_handshake()
                    done_s = True
                except ssl.SSLWantReadError:
                    pass
            moved = self._pump()
            if done_c and done_s and not moved:
                return
        raise RuntimeError("lab TLS handshake did not complete")

    def _read_all(self, endpoint: ssl.SSLObject) -> bytes:
        chunks = []
        while True:
            try:
                chunk = endpoint.read(65536)
            except ssl.SSLWantReadError:
                break
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)

    def exchange(self, request: bytes, handler) -> bytes:
        self.client.write(request)
        self._pump()
        received = self._read_all(self.server)
        self.conn.capture.tick(0.004)
        response = handler(received)
        self.server.write(response)
        self._pump()
        result = self._read_all(self.client)
        self._pump()  # post-handshake tickets etc.
        return result

    def close(self) -> None:
        self.conn.close()
