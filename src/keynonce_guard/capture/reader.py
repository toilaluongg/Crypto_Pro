"""Budgeted pcap/pcapng packet reader built on dpkt (pure parsing, no execution)."""

from __future__ import annotations

import io
import socket
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field

import dpkt

from .ingest import PCAPNG_MAGIC, CaptureFile, CaptureRejected

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228
LINKTYPE_IPV6 = 229
LINKTYPE_BSD_RAW = 12
LINKTYPE_LOOP = 108
LINKTYPE_LINUX_SLL2 = 276
VXLAN_PORT = 4789
GTP_USER_PORT = 2152  # 3GPP TS 29.281
MAX_TUNNELS = 4
EARLIEST_CLOCK = 946_684_800  # 2000-01-01; an earlier time means that the clock was not set

# pcapng block types (IETF draft-ietf-opsawg-pcapng)
SECTION_HEADER, INTERFACE, OLD_PACKET, SIMPLE_PACKET, ENHANCED_PACKET = (
    0x0A0D0D0A, 1, 2, 3, 6)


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


@dataclass(frozen=True)
class _Interface:
    linktype: int
    snaplen: int
    ticks: float  # per second
    offset: int


def _interface(body: bytes, order: str) -> _Interface:
    linktype, _, snaplen = struct.unpack_from(order + "HHI", body)
    ticks, offset, pos = 1e6, 0, 8
    while pos + 4 <= len(body):
        code, length = struct.unpack_from(order + "HH", body, pos)
        value = body[pos + 4 : pos + 4 + length]
        if code == 0:
            break
        if code == 9 and length == 1:  # if_tsresol
            ticks = float((2 if value[0] & 0x80 else 10) ** (value[0] & 0x7F))
        elif code == 14 and length == 8:  # if_tsoffset, seconds
            offset = struct.unpack(order + "q", value)[0]
        pos += 4 + (length + 3) // 4 * 4
    return _Interface(linktype, snaplen, ticks, offset)


def _pcapng(data: bytes) -> Iterator[tuple[float, int, bytes]]:
    """(time, link type, packet). A capture that Wireshark merged or took from several devices
    has one clock resolution and one link type per interface, not one per file."""
    pos, order = 0, "<"
    interfaces: list[_Interface] = []
    last = 0.0
    while pos + 12 <= len(data):
        if data[pos : pos + 4] == PCAPNG_MAGIC:
            order = "<" if data[pos + 8 : pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []  # interface numbers start again in each section
        kind, length = struct.unpack_from(order + "II", data, pos)
        if length < 12 or length % 4 or pos + length > len(data):
            raise ValueError("pcapng block is damaged")
        body = data[pos + 8 : pos + length - 4]
        pos += length
        if kind == INTERFACE:
            interfaces.append(_interface(body, order))
        elif kind in (ENHANCED_PACKET, OLD_PACKET):
            if kind == ENHANCED_PACKET:
                index, high, low, size = struct.unpack_from(order + "IIII", body)
            else:
                index, _, high, low, size = struct.unpack_from(order + "HHIII", body)
            if index >= len(interfaces) or 20 + size > len(body) + 3:
                raise ValueError("pcapng packet is damaged")
            source = interfaces[index]
            last = source.offset + ((high << 32) | low) / source.ticks
            yield last, source.linktype, body[20 : 20 + size]
        elif kind == SIMPLE_PACKET and interfaces:
            size = struct.unpack_from(order + "I", body)[0]
            if interfaces[0].snaplen:
                size = min(size, interfaces[0].snaplen)
            yield last, interfaces[0].linktype, body[4 : 4 + size]  # this block has no time
    if pos < len(data):
        raise ValueError("pcapng block is damaged")


def _pcap(data: bytes) -> Iterator[tuple[float, int, bytes]]:
    reader = dpkt.pcap.Reader(io.BytesIO(data))
    linktype = reader.datalink()
    for ts, buf in reader:
        yield float(ts), linktype, buf


def read_packets(
    capture: CaptureFile, packet_budget: int, stats: ReadStats
) -> tuple[list[TcpSegment], list[UdpDatagram]]:
    """Return TCP segments and UDP datagrams; malformed tails stop the file with a warning."""
    try:
        if capture.data[:4] == PCAPNG_MAGIC:
            if capture.data[8:12] not in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d"):
                raise ValueError("byte order")
            iterator = _pcapng(capture.data)
        else:
            dpkt.pcap.Reader(io.BytesIO(capture.data))  # checks the header
            iterator = _pcap(capture.data)
    except (ValueError, dpkt.dpkt.Error, struct.error) as exc:
        raise CaptureRejected(f"{capture.path}: header capture không hợp lệ") from exc

    segments: list[TcpSegment] = []
    datagrams: list[UdpDatagram] = []
    frame = 0
    while True:
        try:
            ts, linktype, buf = next(iterator)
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


def _ip(buf: bytes) -> dpkt.Packet:
    return dpkt.ip6.IP6(buf) if buf[:1] and buf[0] >> 4 == 6 else dpkt.ip.IP(buf)


def _inside_tunnels(ip: object) -> object:
    """The innermost IP packet of IP-in-IP, GRE, VXLAN (container networks) and GTP-U."""
    for _ in range(MAX_TUNNELS):
        if not isinstance(ip, dpkt.ip.IP | dpkt.ip6.IP6):
            return ip
        inner = ip.data
        if isinstance(inner, dpkt.gre.GRE):
            inner = inner.data
        elif isinstance(inner, dpkt.udp.UDP) and inner.dport == VXLAN_PORT:
            raw = bytes(inner.data)
            if len(raw) < 22 or not raw[0] & 0x08:
                return ip
            inner = dpkt.ethernet.Ethernet(raw[8:])
        elif isinstance(inner, dpkt.udp.UDP) and GTP_USER_PORT in (inner.sport, inner.dport):
            raw = bytes(inner.data)
            if len(raw) < 28 or raw[0] >> 4 != 3 or raw[1] != 0xFF:
                return ip
            start = 12 if raw[0] & 7 else 8
            following = raw[11] if raw[0] & 4 else 0
            while following and start < len(raw) and raw[start]:
                step = 4 * raw[start]
                following = raw[start + step - 1]
                start += step
            inner = _ip(raw[start:])
        if isinstance(inner, dpkt.ethernet.Ethernet):
            inner = inner.data
        if not isinstance(inner, dpkt.ip.IP | dpkt.ip6.IP6):
            return ip
        ip = inner
    return ip


def _decode(
    path: str, frame: int, ts: float, buf: bytes, linktype: int, stats: ReadStats
) -> TcpSegment | UdpDatagram | None:
    try:
        if linktype == LINKTYPE_ETHERNET:
            ip = dpkt.ethernet.Ethernet(buf).data
        elif linktype == LINKTYPE_LINUX_SLL:
            ip = dpkt.sll.SLL(buf).data
        elif linktype in (LINKTYPE_NULL, LINKTYPE_LOOP):
            ip = _ip(buf[4:])
        elif linktype == LINKTYPE_LINUX_SLL2:
            ip = _ip(buf[20:]) if buf[:2] in (b"\x08\x00", b"\x86\xdd") else None
        elif linktype in (LINKTYPE_RAW, LINKTYPE_BSD_RAW, LINKTYPE_IPV4, LINKTYPE_IPV6):
            ip = _ip(buf)
        else:
            stats.unsupported_linktype += 1
            return None
        ip = _inside_tunnels(ip)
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
