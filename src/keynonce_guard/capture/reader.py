"""Budgeted pcap/pcapng packet reader built on dpkt (pure parsing, no execution)."""

from __future__ import annotations

import socket
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field

import dpkt

from .ingest import PCAPNG_MAGIC, CaptureFile, CaptureRejected
from .layers import BROKEN, Below, Fragments, IpPacket, innermost, link_payload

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


@dataclass(frozen=True)
class LinkMessage:
    """What is neither TCP nor UDP and still shows how a password or a key is used."""

    file: str
    frame: int
    ts: float
    kind: str
    src: str
    dst: str
    payload: bytes = field(repr=False)


ROUTING = {88: "eigrp", 89: "ospf", 112: "vrrp"}


@dataclass
class ReadStats:
    packets: int = 0
    tcp_segments: int = 0
    udp_datagrams: int = 0
    ignored: int = 0
    non_ip: int = 0
    unsupported_linktype: int = 0
    undecodable: int = 0  # the packet parser itself failed on these
    warnings: list[str] = field(default_factory=list)
    file_times: dict[str, list[float]] = field(default_factory=dict)  # path -> [first, last]
    messages: list[LinkMessage] = field(default_factory=list, repr=False)
    signed: set[tuple] = field(default_factory=set, repr=False)  # flows with TCP MD5, named once
    # path -> (outer source, outer target, port) -> [frames]: overlay frames read in the clear
    overlays: dict[str, dict[tuple[str, str, int], list[int]]] = field(default_factory=dict,
                                                                      repr=False)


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


PCAP_KINDS = {  # magic number, little-endian -> (byte order, ticks per second, record header size)
    b"\xd4\xc3\xb2\xa1": ("<", 1e6, 16), b"\xa1\xb2\xc3\xd4": (">", 1e6, 16),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9, 16), b"\xa1\xb2\x3c\x4d": (">", 1e9, 16),
    b"\x34\xcd\xb2\xa1": ("<", 1e6, 24), b"\xa1\xb2\xcd\x34": (">", 1e6, 24)}
LARGEST_PACKET = 1 << 26


def _record(data: bytes, pos: int, order: str) -> tuple[int, int, int] | None:
    """(seconds, fraction, stored size) of a record header, or None when it cannot be one."""
    if pos + 16 > len(data):
        return None
    seconds, fraction, size, original = struct.unpack_from(order + "IIII", data, pos)
    if size > LARGEST_PACKET or original > LARGEST_PACKET:
        return None
    return seconds, fraction, size


def _fitting(data: bytes, order: str, header: int) -> int:
    """How many of the first records follow each other when headers have this size."""
    pos = 24
    for count in range(20):
        if pos == len(data):
            return 20
        record = _record(data, pos, order)
        if record is None or pos + header + record[2] > len(data):
            return count
        pos += header + record[2]
    return 20


def _pcap(data: bytes) -> Iterator[tuple[float, int, bytes]]:
    order, ticks, header = PCAP_KINDS[data[:4]]
    linktype = struct.unpack_from(order + "I", data, 20)[0] & 0xFFFF
    if header == 16:
        # Red Hat 6.1 and Nokia wrote longer headers under the usual magic number
        header = max((16, 24, 20), key=lambda size: _fitting(data, order, size))
    pos = 24
    while pos < len(data):
        record = _record(data, pos, order)
        if record is None or pos + header > len(data):
            raise ValueError("pcap record is damaged")
        seconds, fraction, size = record
        pos += header
        yield seconds + fraction / ticks, linktype, data[pos : pos + size]
        pos += size
    if pos > len(data):
        raise ValueError("pcap record is cut")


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
            if capture.data[:4] not in PCAP_KINDS or len(capture.data) < 24:
                raise ValueError("header")
            iterator = _pcap(capture.data)
    except (ValueError, dpkt.dpkt.Error, struct.error) as exc:
        raise CaptureRejected(f"{capture.path}: header capture không hợp lệ") from exc

    segments: list[TcpSegment] = []
    datagrams: list[UdpDatagram] = []
    fragments = Fragments()
    frame = 0
    while True:
        try:
            ts, linktype, buf = next(iterator)
        except StopIteration:
            break
        except (*BROKEN, OverflowError):
            stats.warnings.append(f"{capture.path}: capture bị cắt hoặc hỏng sau frame {frame}")
            break
        if stats.packets >= packet_budget:
            stats.warnings.append(f"{capture.path}: chỉ đọc {frame} gói đầu, hết ngân sách "
                                  f"{packet_budget} gói; phần sau chưa được kiểm tra")
            break
        frame += 1
        stats.packets += 1
        span = stats.file_times.setdefault(capture.path, [float(ts), float(ts)])
        span[0], span[1] = min(span[0], float(ts)), max(span[1], float(ts))
        fragments.now = frame, float(ts)
        packet = _decode(capture.path, frame, float(ts), buf, linktype, stats, fragments)
        if isinstance(packet, TcpSegment):
            stats.tcp_segments += 1
            segments.append(packet)
        elif isinstance(packet, UdpDatagram):
            stats.udp_datagrams += 1
            datagrams.append(packet)
        elif isinstance(packet, LinkMessage):
            stats.messages.append(packet)
        else:
            stats.ignored += 1
    for source, target, port, number in fragments.overlays:
        pair = (_address(source), _address(target), port)
        stats.overlays.setdefault(capture.path, {}).setdefault(pair, []).append(number)
    for number, ts, ip in fragments.unfinished():
        packet = _transport(capture.path, number, ts, innermost(ip, Fragments()), stats)
        if isinstance(packet, TcpSegment):
            segments.append(packet)
        elif isinstance(packet, UdpDatagram):
            datagrams.append(packet)
    return sorted(segments, key=lambda s: s.frame), sorted(datagrams, key=lambda d: d.frame)


def _address(raw: bytes) -> str:
    try:
        return socket.inet_ntop(socket.AF_INET6 if len(raw) == 16 else socket.AF_INET, raw)
    except (ValueError, OSError):
        return raw.hex()


def _decode(
    path: str, frame: int, ts: float, buf: bytes, linktype: int, stats: ReadStats,
    fragments: Fragments,
) -> TcpSegment | UdpDatagram | LinkMessage | None:
    try:
        ip = innermost(link_payload(linktype, buf), fragments)
    except LookupError as exc:
        if isinstance(exc, IndexError):
            return None
        stats.unsupported_linktype += 1
        return None
    except BROKEN:
        return None
    except Exception:  # noqa: BLE001 - a packet that breaks the parser must not cost the capture
        stats.undecodable += 1
        return None
    return _transport(path, frame, ts, ip, stats)


def _transport(
    path: str, frame: int, ts: float, ip: IpPacket | None, stats: ReadStats,
) -> TcpSegment | UdpDatagram | LinkMessage | None:
    if isinstance(ip, Below):
        source, target = (end or ip.kind for end in ip.ends)
        return LinkMessage(path, frame, ts, ip.kind, source, target, ip.data)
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
        number = ip.p if family == socket.AF_INET else getattr(ip, "p", ip.nxt)
        if number not in ROUTING:
            return None
        return LinkMessage(path, frame, ts, ROUTING[number], src, dst,
                           getattr(ip, "wire", None) or bytes(ip.data))
    if b"\x13\x12" in bytes(tcp.opts) and _signed(bytes(tcp.opts)):
        ends = (f"{src}:{tcp.sport}", f"{dst}:{tcp.dport}")
        if tcp.sport < tcp.dport:  # the service has the lower number
            ends = ends[::-1]
        if (path, ends) not in stats.signed:
            stats.signed.add((path, ends))
            stats.messages.append(LinkMessage(path, frame, ts, "tcp-md5", *ends, b""))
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


def _signed(options: bytes) -> bool:
    """The TCP MD5 signature option (kind 19, RFC 2385)."""
    at = 0
    while at < len(options) and options[at]:
        if options[at] == 1:
            at += 1
            continue
        if options[at] == 19:
            return options[at + 1 : at + 2] == b"\x12"
        if at + 1 >= len(options) or options[at + 1] < 2:
            return False
        at += options[at + 1]
    return False
