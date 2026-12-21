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


@dataclass(frozen=True)
class UdpDatagram:
    file: str
    frame: int
    ts: float
    src: str
    sport: int
    dst: str
    dport: int
    payload: bytes = field(repr=False)


@dataclass
class ReadStats:
    packets: int = 0
    tcp_segments: int = 0
    udp_datagrams: int = 0
    ignored: int = 0
    non_ip: int = 0
    unsupported_linktype: int = 0
    warnings: list[str] = field(default_factory=list)
    file_times: dict[str, list[float]] = field(default_factory=dict)  # path -> [first, last]


def read_segments(
    capture: CaptureFile, packet_budget: int, stats: ReadStats
) -> list[TcpSegment]:
    return read_packets(capture, packet_budget, stats)[0]


def read_packets(
    capture: CaptureFile, packet_budget: int, stats: ReadStats
) -> tuple[list[TcpSegment], list[UdpDatagram]]:
    """Return TCP segments and UDP datagrams; malformed tails stop the file with a warning."""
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
    datagrams: list[UdpDatagram] = []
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
        span = stats.file_times.setdefault(capture.path, [float(ts), float(ts)])
        span[0], span[1] = min(span[0], float(ts)), max(span[1], float(ts))
        if stats.packets > packet_budget:
            raise CaptureRejected("Vượt ngân sách số gói tin")
        packet = _decode(capture.path, frame, float(ts), buf, linktype, stats)
        if isinstance(packet, TcpSegment):
            stats.tcp_segments += 1
            segments.append(packet)
        elif isinstance(packet, UdpDatagram):
            stats.udp_datagrams += 1
            datagrams.append(packet)
        else:
            stats.ignored += 1
    return segments, datagrams


def _decode(
    path: str, frame: int, ts: float, buf: bytes, linktype: int, stats: ReadStats
) -> TcpSegment | UdpDatagram | None:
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
            stats.unsupported_linktype += 1
            return None
    except (dpkt.dpkt.Error, ValueError, IndexError, struct.error):
        return None
    if isinstance(ip, dpkt.ip.IP):
        family = socket.AF_INET
    elif isinstance(ip, dpkt.ip6.IP6):
        family = socket.AF_INET6
    else:
        stats.non_ip += 1
        return None
    tcp = ip.data
    try:
        src = socket.inet_ntop(family, ip.src)
        dst = socket.inet_ntop(family, ip.dst)
    except (ValueError, OSError):
        return None
    if isinstance(tcp, dpkt.udp.UDP):
        return UdpDatagram(path, frame, ts, src, tcp.sport, dst, tcp.dport, bytes(tcp.data))
    if not isinstance(tcp, dpkt.tcp.TCP):
        return None
    return TcpSegment(
        file=path,
        frame=frame,
        ts=ts,
        src=src,
        sport=tcp.sport,
        dst=dst,
        dport=tcp.dport,
        seq=tcp.seq,
        flags=tcp.flags,
        payload=bytes(tcp.data),
    )
