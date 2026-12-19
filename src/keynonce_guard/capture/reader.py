"""Budgeted pcap/pcapng packet reader built on dpkt (pure parsing, no execution)."""

from __future__ import annotations

import io
import socket
import struct
from dataclasses import dataclass, field

import dpkt

from .ingest import PCAPNG_MAGIC, CaptureFile, CaptureRejected

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228
LINKTYPE_IPV6 = 229


@dataclass(frozen=True)
class TcpSegment:
    file: str
    frame: int
    ts: float
    src: str
    sport: int
    dst: str
    dport: int
    seq: int
    flags: int
    payload: bytes = field(repr=False)

    @property
    def syn(self) -> bool:
        return bool(self.flags & dpkt.tcp.TH_SYN)

    @property
    def ack(self) -> bool:
        return bool(self.flags & dpkt.tcp.TH_ACK)


@dataclass
class ReadStats:
    packets: int = 0
    tcp_segments: int = 0
    ignored: int = 0
    warnings: list[str] = field(default_factory=list)


def read_segments(
    capture: CaptureFile, packet_budget: int, stats: ReadStats
) -> list[TcpSegment]:
    """Return TCP segments; malformed tails stop the file with a warning (never a traceback)."""
    stream = io.BytesIO(capture.data)
    try:
        reader = (
            dpkt.pcapng.Reader(stream)
            if capture.data[:4] == PCAPNG_MAGIC
            else dpkt.pcap.Reader(stream)
        )
        linktype = reader.datalink()
    except (ValueError, dpkt.dpkt.Error, struct.error) as exc:
        raise CaptureRejected(f"{capture.path}: header capture không hợp lệ") from exc

    segments: list[TcpSegment] = []
    frame = 0
    iterator = iter(reader)
    while True:
        try:
            ts, buf = next(iterator)
        except StopIteration:
            break
        except (ValueError, dpkt.dpkt.Error, struct.error):
            stats.warnings.append(f"{capture.path}: capture bị cắt hoặc hỏng sau frame {frame}")
            break
        frame += 1
        stats.packets += 1
        if stats.packets > packet_budget:
            raise CaptureRejected("Vượt ngân sách số gói tin")
        segment = _decode(capture.path, frame, float(ts), buf, linktype)
        if segment is None:
            stats.ignored += 1
            continue
        stats.tcp_segments += 1
        segments.append(segment)
    return segments


def _decode(path: str, frame: int, ts: float, buf: bytes, linktype: int) -> TcpSegment | None:
    try:
        if linktype == LINKTYPE_ETHERNET:
            ip = dpkt.ethernet.Ethernet(buf).data
        elif linktype == LINKTYPE_LINUX_SLL:
            ip = dpkt.sll.SLL(buf).data
        elif linktype == LINKTYPE_NULL:
            ip = dpkt.loopback.Loopback(buf).data
        elif linktype in (LINKTYPE_RAW, LINKTYPE_IPV4, LINKTYPE_IPV6):
            ip = dpkt.ip6.IP6(buf) if buf[:1] and buf[0] >> 4 == 6 else dpkt.ip.IP(buf)
        else:
            return None
    except (dpkt.dpkt.Error, ValueError, IndexError):
        return None
    if isinstance(ip, dpkt.ip.IP):
        family = socket.AF_INET
    elif isinstance(ip, dpkt.ip6.IP6):
        family = socket.AF_INET6
    else:
        return None
    tcp = ip.data
    if not isinstance(tcp, dpkt.tcp.TCP):
        return None
    return TcpSegment(
        file=path,
        frame=frame,
        ts=ts,
        src=socket.inet_ntop(family, ip.src),
        sport=tcp.sport,
        dst=socket.inet_ntop(family, ip.dst),
        dport=tcp.dport,
        seq=tcp.seq,
        flags=tcp.flags,
        payload=bytes(tcp.data),
    )
