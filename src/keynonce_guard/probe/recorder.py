"""Record the bytes of a live probe connection and write them as a pcapng evidence file.

The frames are rebuilt from what the socket actually sent and received (real endpoint addresses,
real payload, wall-clock timestamps), so the probe output can be opened in Wireshark and fed to
the same capture analyzer as any uploaded capture.
"""

from __future__ import annotations

import io
import ipaddress
import socket
import time
from dataclasses import dataclass, field

import dpkt

MSS = 1400


@dataclass
class RecordedConnection:
    client: tuple[str, int]
    server: tuple[str, int]
    started: float = field(default_factory=time.time)
    chunks: list[tuple[float, str, bytes]] = field(default_factory=list, repr=False)

    def sent(self, data: bytes) -> None:
        if data:
            self.chunks.append((time.time(), "c", bytes(data)))

    def received(self, data: bytes) -> None:
        if data:
            self.chunks.append((time.time(), "s", bytes(data)))

    @property
    def bytes_received(self) -> int:
        return sum(len(d) for _, side, d in self.chunks if side == "s")


def _mac(address: str) -> bytes:
    packed = ipaddress.ip_address(address).packed
    return b"\x02\x00" + packed[-4:]


class _Frames:
    def __init__(self, conn: RecordedConnection) -> None:
        self.conn = conn
        self.ends = {"c": conn.client, "s": conn.server}
        self.seq = {"c": 0x10000000, "s": 0x20000000}
        self.frames: list[tuple[float, bytes]] = []
        self.v6 = ipaddress.ip_address(conn.server[0]).version == 6

    def segment(self, ts: float, side: str, flags: int, payload: bytes = b"") -> None:
        other = "s" if side == "c" else "c"
        (src, sport), (dst, dport) = self.ends[side], self.ends[other]
        tcp = dpkt.tcp.TCP(sport=sport, dport=dport, seq=self.seq[side] % 2**32,
                           ack=self.seq[other] % 2**32, flags=flags, win=65535, data=payload)
        if self.v6:
            ip = dpkt.ip6.IP6(src=ipaddress.ip_address(src).packed,
                              dst=ipaddress.ip_address(dst).packed, nxt=dpkt.ip.IP_PROTO_TCP,
                              hlim=64, data=tcp, plen=len(tcp))
            eth_type = dpkt.ethernet.ETH_TYPE_IP6
        else:
            ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst),
                            p=dpkt.ip.IP_PROTO_TCP, ttl=64, data=tcp)
            ip.len = len(ip)
            eth_type = dpkt.ethernet.ETH_TYPE_IP
        eth = dpkt.ethernet.Ethernet(src=_mac(src), dst=_mac(dst), type=eth_type, data=ip)
        self.frames.append((ts, bytes(eth)))

    def build(self) -> list[tuple[float, bytes]]:
        t0 = self.conn.started
        self.segment(t0, "c", dpkt.tcp.TH_SYN)
        self.seq["c"] += 1
        self.segment(t0, "s", dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK)
        self.seq["s"] += 1
        self.segment(t0, "c", dpkt.tcp.TH_ACK)
        last = t0
        for ts, side, data in self.conn.chunks:
            for start in range(0, len(data), MSS):
                chunk = data[start : start + MSS]
                self.segment(ts, side, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, chunk)
                self.seq[side] += len(chunk)
            last = ts
        self.segment(last, "c", dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK)
        self.seq["c"] += 1
        self.segment(last, "s", dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK)
        self.seq["s"] += 1
        self.segment(last, "c", dpkt.tcp.TH_ACK)
        return self.frames


def write_pcapng(connections: list[RecordedConnection]) -> bytes:
    frames: list[tuple[float, bytes]] = []
    for conn in connections:
        frames.extend(_Frames(conn).build())
    frames.sort(key=lambda item: item[0])
    buffer = io.BytesIO()
    writer = dpkt.pcapng.Writer(buffer, snaplen=65535, linktype=dpkt.pcap.DLT_EN10MB)
    for ts, frame in frames:
        writer.writepkt(frame, ts=ts)
    return buffer.getvalue()
