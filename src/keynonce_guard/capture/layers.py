"""From a captured frame to the innermost IP packet: link types, tunnels and IPv4 fragments.

Tunnels matter because a mirror port, a container network, a mobile core or an access line wraps
the traffic to be judged. Unknown wrappers leave the outer packet as it is.
"""

from __future__ import annotations

import struct

import dpkt

LINK_NULL, LINK_ETHERNET, LINK_PPP, LINK_BSD_RAW, LINK_PPP_HDLC, LINK_PPPOE = 0, 1, 9, 12, 50, 51
LINK_RAW, LINK_WIFI, LINK_LOOP, LINK_SLL, LINK_RADIOTAP = 101, 105, 108, 113, 127
LINK_IPV4, LINK_IPV6, LINK_SLL2 = 228, 229, 276

VLAN_TAGS = (0x8100, 0x88A8, 0x9100)
MPLS = (0x8847, 0x8848)
PPPOE_SESSION, PPP, ETHERNET_IN_GRE = 0x8864, 0x880B, 0x6558
ERSPAN_2, ERSPAN_3 = 0x88BE, 0x22EB
SNAP = b"\xaa\xaa\x03\0\0\0"

VXLAN_PORTS = (4789, 8472)  # RFC 7348 and the older default of the Linux kernel
GENEVE_PORT = 6081  # RFC 8926
GTP_USER_PORT = 2152  # 3GPP TS 29.281
L2TP_PORT = 1701  # RFC 2661
MAX_DEPTH = 8
MAX_FRAGMENTED = 4096

IpPacket = dpkt.ip.IP | dpkt.ip6.IP6
BROKEN = (dpkt.dpkt.Error, ValueError, IndexError, struct.error)


def _u16(data: bytes, at: int) -> int:
    return struct.unpack_from(">H", data, at)[0]


def _raw_ip(data: bytes) -> IpPacket | None:
    version = data[0] >> 4 if data else 0
    if version == 4:
        ip = dpkt.ip.IP(data)
        ip.wire = data[4 * ip.hl : ip.len or len(data)]  # as sent: dpkt rewrites what it parsed
        return ip
    return dpkt.ip6.IP6(data) if version == 6 else None


def _ppp(data: bytes) -> IpPacket | None:
    if data[:2] == b"\xff\x03":
        data = data[2:]
    if data[0] & 1:  # the protocol number may be cut to one byte (RFC 1661)
        kind, data = data[0], data[1:]
    else:
        kind, data = _u16(data, 0), data[2:]
    return _raw_ip(data) if kind in (0x21, 0x57) else None


def _ethernet(data: bytes) -> IpPacket | None:
    kind, data = _u16(data, 12), data[14:]
    if kind < 0x600:  # a length: IEEE 802.3 with LLC and SNAP
        if data[:6] != SNAP:
            return None
        kind, data = _u16(data, 6), data[8:]
    return _typed(kind, data)


def _typed(kind: int, data: bytes) -> IpPacket | None:
    """The IP packet in the payload of an EtherType."""
    while kind in VLAN_TAGS:
        kind, data = _u16(data, 2), data[4:]
    if kind in (0x0800, 0x86DD):
        return _raw_ip(data)
    if kind == PPPOE_SESSION:
        return _ppp(data[6:])
    if kind == PPP:
        return _ppp(data)
    if kind == ETHERNET_IN_GRE:
        return _ethernet(data)
    if kind in MPLS:
        while not data[2] & 1:  # bottom of the label stack
            data = data[4:]
        data = data[4:]
        if data[0] >> 4 in (4, 6):
            return _raw_ip(data)
        return _ethernet(data[4:] if data[0] >> 4 == 0 else data)  # pseudowire, RFC 4448
    return None


def _wifi(data: bytes) -> IpPacket | None:
    """An unencrypted 802.11 data frame."""
    control, flags = data[0], data[1]
    if control & 0x0C != 0x08 or control & 0x40 or flags & 0x40:
        return None
    size = 24 + (6 if flags & 3 == 3 else 0) + (2 if control & 0x80 else 0)
    if data[size : size + 6] != SNAP:
        return None
    return _typed(_u16(data, size + 6), data[size + 8 :])


def link_payload(linktype: int, data: bytes) -> IpPacket | None:
    """The IP packet of a frame; raises LookupError for a link type that is not known."""
    if linktype == LINK_ETHERNET:
        return _ethernet(data)
    if linktype == LINK_SLL:
        return _typed(_u16(data, 14), data[16:])
    if linktype == LINK_SLL2:
        return _typed(_u16(data, 0), data[20:])
    if linktype in (LINK_NULL, LINK_LOOP):
        return _raw_ip(data[4:])
    if linktype in (LINK_RAW, LINK_BSD_RAW, LINK_IPV4, LINK_IPV6):
        return _raw_ip(data)
    if linktype in (LINK_PPP, LINK_PPP_HDLC):
        return _ppp(data)
    if linktype == LINK_PPPOE:
        return _ppp(data[6:])
    if linktype == LINK_WIFI:
        return _wifi(data)
    if linktype == LINK_RADIOTAP:
        return _wifi(data[struct.unpack_from("<H", data, 2)[0] :])
    raise LookupError(linktype)


def _gre(data: bytes) -> IpPacket | None:
    flags, kind = _u16(data, 0), _u16(data, 2)
    start = 4 + sum(4 for bit in (0x8000, 0x2000, 0x1000, 0x0080) if flags & bit)
    data = data[start:]
    if kind == ERSPAN_2:
        return _ethernet(data[8:] if flags & 0x1000 else data)  # type I has no header
    if kind == ERSPAN_3:
        return _ethernet(data[20 if data[11] & 1 else 12 :])
    return _typed(kind, data)


def _gtp(data: bytes) -> IpPacket | None:
    if data[0] >> 4 != 3 or data[1] != 0xFF:
        return None
    start = 12 if data[0] & 7 else 8
    following = data[11] if data[0] & 4 else 0
    while following and data[start]:
        step = 4 * data[start]
        following = data[start + step - 1]
        start += step
    return _raw_ip(data[start:])


def _l2tp(data: bytes) -> IpPacket | None:
    flags = _u16(data, 0)
    if flags & 0x8000 or flags & 0x000F != 2:  # control message, or not version 2
        return None
    start = 6 + (2 if flags & 0x4000 else 0) + (4 if flags & 0x0800 else 0)
    if flags & 0x0200:
        start += 2 + _u16(data, start)
    return _ppp(data[start:])


def _inner(ip: IpPacket, raw: bytes) -> IpPacket | None:
    protocol = ip.p if isinstance(ip, dpkt.ip.IP) else getattr(ip, "p", ip.nxt)
    if protocol in (4, 41):
        return _raw_ip(raw)
    if protocol == 47:
        return _gre(raw)
    if not isinstance(ip.data, dpkt.udp.UDP):
        return None
    ports, data = (ip.data.sport, ip.data.dport), bytes(ip.data.data)
    if ip.data.dport in VXLAN_PORTS and data[0] & 0x08:
        return _ethernet(data[8:])
    if ip.data.dport == GENEVE_PORT and data[0] >> 6 == 0:
        return _typed(_u16(data, 2), data[8 + 4 * (data[0] & 0x3F) :])
    if GTP_USER_PORT in ports:
        return _gtp(data)
    if L2TP_PORT in ports:
        return _l2tp(data)
    return None


class Fragments:
    """Joins IPv4 fragments (RFC 791); large UDP messages of IKE and Kerberos need it."""

    def __init__(self) -> None:
        self.waiting: dict[tuple, dict[int, bytes]] = {}

    def join(self, ip: dpkt.ip.IP, raw: bytes) -> dpkt.ip.IP | None:
        key = (ip.src, ip.dst, ip.p, ip.id)
        if key not in self.waiting and len(self.waiting) >= MAX_FRAGMENTED:
            self.waiting.pop(next(iter(self.waiting)))
        parts = self.waiting.setdefault(key, {})
        start = ip.offset * 8
        parts.setdefault(start, raw)
        if not ip.mf:
            parts[-1] = start.to_bytes(4, "big")
        if -1 not in parts:
            return None
        end, whole = int.from_bytes(parts[-1], "big"), b""
        while len(whole) in parts:
            piece = parts[len(whole)]
            if not piece:
                return None
            at = len(whole)
            whole += piece
            if at == end:
                del self.waiting[key]
                head = dpkt.ip.IP(src=ip.src, dst=ip.dst, p=ip.p, id=ip.id, ttl=ip.ttl)
                return dpkt.ip.IP(bytes(head)[:2] + min(20 + len(whole), 65535).to_bytes(2, "big")
                                  + bytes(head)[4:20] + whole)
        return None


def _payload(ip: IpPacket) -> bytes:
    return getattr(ip, "wire", None) or bytes(ip.data)


def innermost(ip: IpPacket | None, fragments: Fragments) -> IpPacket | None:
    """Follow the tunnels to the last IP packet. None: an incomplete fragment, or no IP."""
    for _ in range(MAX_DEPTH):
        if ip is None:
            return None
        raw = _payload(ip)
        if isinstance(ip, dpkt.ip.IP) and (ip.mf or ip.offset):
            ip = fragments.join(ip, raw)
            continue
        try:
            inside = _inner(ip, raw)
        except BROKEN:
            return ip
        if inside is None:
            return ip
        ip = inside
    return ip
