"""From a captured frame to the innermost IP packet: link types, tunnels and IP fragments.

Tunnels matter because a mirror port, a container network, a mobile core or an access line wraps
the traffic to be judged. Unknown wrappers leave the outer packet as it is.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, replace

import dpkt

LINK_NULL, LINK_ETHERNET, LINK_PPP, LINK_BSD_RAW, LINK_PPP_HDLC, LINK_PPPOE = 0, 1, 9, 12, 50, 51
LINK_RAW, LINK_WIFI, LINK_LOOP, LINK_SLL, LINK_RADIOTAP = 101, 105, 108, 113, 127
LINK_IPV4, LINK_IPV6, LINK_SLL2 = 228, 229, 276
LINK_CISCO_HDLC, LINK_FRAME_RELAY, LINK_ENC, LINK_PFLOG, LINK_MPACKET = 104, 107, 109, 117, 274
LINK_PRISM, LINK_AVS, LINK_PPI, LINK_NFLOG = 119, 163, 192, 239
LINK_PKTAP = (149, 258)  # macOS: `tcpdump -i any` and Xcode

VLAN_TAGS = (0x8100, 0x88A8, 0x9100)
MPLS = (0x8847, 0x8848)
EAPOL, WIFI_PREAUTH = 0x888E, 0x88C7
SNMP = 0x814C  # RFC 4789
PPPOE_SESSION, PPP, ETHERNET_IN_GRE = 0x8864, 0x880B, 0x6558
ERSPAN_2, ERSPAN_3 = 0x88BE, 0x22EB
WIFI_IN_ETHERNET = 0x2452  # 802.11 frames as drivers of Intel Centrino cards store them
SNAP = b"\xaa\xaa\x03\0\0\0"

VXLAN_PORTS = (4789, 8472)  # RFC 7348 and the older default of the Linux kernel
GENEVE_PORT = 6081  # RFC 8926
GTP_USER_PORT = 2152  # 3GPP TS 29.281
L2TP_PORT = 1701  # RFC 2661
MAX_DEPTH = 8
MAX_FRAGMENTED = 4096



@dataclass(frozen=True)
class Below:
    """A message that ends below IP but says how a password or a key is used."""

    kind: str  # pap | chap | wifi | eapol
    data: bytes
    ends: tuple[str, str] = ("", "")


IpPacket = dpkt.ip.IP | dpkt.ip6.IP6 | Below
BROKEN = (dpkt.dpkt.Error, ValueError, IndexError, struct.error)


def _u16(data: bytes, at: int) -> int:
    return struct.unpack_from(">H", data, at)[0]


def _raw_ip(data: bytes) -> IpPacket | None:
    version = data[0] >> 4 if data else 0
    if version == 4:
        ip = dpkt.ip.IP(data)
        ip.wire = data[4 * ip.hl : ip.len or len(data)]  # as sent: dpkt rewrites what it parsed
        return ip
    if version != 6:
        return None
    ip = dpkt.ip6.IP6(data)
    start = 40 + sum(header.length for header in ip.all_extension_headers)
    ip.wire = data[start : 40 + ip.plen if ip.plen else len(data)]
    return ip


def _ppp(data: bytes) -> IpPacket | None:
    if data[:2] == b"\xff\x03":
        data = data[2:]
    if data[0] & 1:  # the protocol number may be cut to one byte (RFC 1661)
        kind, data = data[0], data[1:]
    else:
        kind, data = _u16(data, 0), data[2:]
    if kind in (0xC023, 0xC223):  # RFC 1334 and RFC 1994
        return Below("pap" if kind == 0xC023 else "chap", data)
    if kind == 0xC227:  # EAP (RFC 3748) as the logon of the link, put as EAPOL carries it
        return Below("eapol", b"\x02\x00" + len(data).to_bytes(2, "big") + data)
    return _raw_ip(data) if kind in (0x21, 0x57) else None


def _ethernet(data: bytes) -> IpPacket | None:
    ends = data[6:12], data[:6]
    kind, data = _u16(data, 12), data[14:]
    if kind < 0x600:  # a length: IEEE 802.3 with LLC and SNAP
        if data[:6] != SNAP:
            return None
        kind, data = _u16(data, 6), data[8:]
    return _named(_typed(kind, data), ends)


def _named(found: IpPacket | None, ends: tuple[bytes, bytes]) -> IpPacket | None:
    """EAPOL and SNMP on Ethernet have no IP address."""
    if isinstance(found, Below) and found.kind in ("eapol", "snmp"):
        return replace(found, ends=(ends[0].hex(":"), ends[1].hex(":")))
    return found


def _typed(kind: int, data: bytes) -> IpPacket | None:
    """The IP packet in the payload of an EtherType."""
    while kind in VLAN_TAGS:
        kind, data = _u16(data, 2), data[4:]
    if kind in (0x0800, 0x86DD):
        return _raw_ip(data)
    if kind in (EAPOL, WIFI_PREAUTH):
        return Below("eapol", data)
    if kind == SNMP:
        return Below("snmp", data)
    if kind == PPPOE_SESSION:
        return _ppp(data[6:])
    if kind == PPP:
        return _ppp(data)
    if kind == WIFI_IN_ETHERNET:
        return _wifi(data)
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


def wifi_header(data: bytes) -> int:
    """The size of the header of an 802.11 data frame."""
    size = 24 + (6 if data[1] & 3 == 3 else 0)
    if data[0] & 0x80:  # QoS; the order bit then announces the HT control field
        size += 6 if data[1] & 0x80 else 2
    return size


def _wifi(data: bytes) -> IpPacket | None:
    """The packet of an unencrypted 802.11 data frame; other frames tell how it is protected."""
    control, flags = data[0], data[1]
    if control in (0x80, 0x50) or control == 0xB0 and flags & 0x40:  # beacon, probe response, WEP
        return Below("wifi", data)
    if control & 0x0C != 0x08 or control & 0x40:
        return None
    size = wifi_header(data)
    if flags & 0x40:  # WEP has no extended IV; TKIP, CCMP and GCMP do
        return None if data[size + 3] & 0x20 else Below("wifi", data)
    if data[size : size + 6] != SNAP:
        return None
    return _named(_typed(_u16(data, size + 6), data[size + 8 :]), (data[10:16], data[4:10]))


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
    if linktype == LINK_CISCO_HDLC:
        return _typed(_u16(data, 2), data[4:])
    if linktype == LINK_FRAME_RELAY:
        return _frame_relay(data)
    if linktype == LINK_ENC:
        return _raw_ip(data[12:])
    if linktype == LINK_PFLOG:
        return _raw_ip(data[(data[0] + 3) & ~3 :])
    if linktype == LINK_MPACKET:
        return _ethernet(data[8:])
    if linktype in (LINK_PRISM, LINK_AVS):
        order = ">" if linktype == LINK_AVS or data[:2] == b"\x80\x21" else "<"
        return _wifi(data[struct.unpack_from(order + "I", data, 4)[0] :])
    if linktype == LINK_PPI:
        size, inside = struct.unpack_from("<xxHI", data)
        return None if inside == LINK_PPI else link_payload(inside, data[size:])
    if linktype in LINK_PKTAP:
        size, _, inside = struct.unpack_from("<III", data)
        if inside in LINK_PKTAP or not 12 <= size <= 1024:
            raise LookupError(linktype)
        return link_payload(inside, data[size:])
    if linktype == LINK_NFLOG:
        return _nflog(data)
    raise LookupError(linktype)


def _frame_relay(data: bytes) -> IpPacket | None:
    """RFC 2427: address, control, padding, then the number of the network protocol."""
    at = 2
    while not data[at - 1] & 1:
        at += 1
    if data[at] != 3:
        return _typed(_u16(data, at), data[at + 2 :])  # the older encapsulation of Cisco
    at += 1 if data[at + 1] else 2
    if data[at] in (0xCC, 0x8E):
        return _raw_ip(data[at + 1 :])
    return _typed(_u16(data, at + 4), data[at + 6 :]) if data[at] == 0x80 else None


def _nflog(data: bytes) -> IpPacket | None:
    at = 4
    while at + 4 <= len(data):
        size, kind = struct.unpack_from("<HH", data, at)
        if size < 4:
            return None
        if kind & 0x7FFF == 9:  # NFULA_PAYLOAD
            return _raw_ip(data[at + 4 : at + size])
        at += (size + 3) & ~3
    return None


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


@dataclass
class _Waiting:
    head: bytes  # an IP header with the length still missing
    at: tuple[int, float]  # frame and time of the first fragment seen
    parts: dict[int, bytes]
    end: int | None = None  # where the last fragment starts


class Fragments:
    """Joins IP fragments (RFC 791, RFC 8200); large UDP messages of IKE, Kerberos and DNS need it."""

    def __init__(self) -> None:
        self.waiting: dict[tuple, _Waiting] = {}
        self.now: tuple[int, float] = (0, 0.0)
        # (outer source, outer target, port, frame) of every VXLAN or Geneve frame that was read
        self.overlays: list[tuple[bytes, bytes, int, int]] = []

    def join(self, ip: IpPacket, raw: bytes) -> IpPacket | None:
        if isinstance(ip, dpkt.ip.IP):
            kind, number, start, more = ip.p, ip.id, ip.offset * 8, ip.mf
            head = bytes([0x45, 0, 0, 0]) + struct.pack(">HHBBH", ip.id, 0, ip.ttl, kind, 0)
        else:
            cut = ip.extension_hdrs[44]
            kind, number, start, more = cut.nxt, cut.id, cut.frag_off * 8, cut.m_flag
            head = struct.pack(">IHBB", 6 << 28, 0, kind, ip.hlim)
        key = (ip.src, ip.dst, kind, number)
        if key not in self.waiting and len(self.waiting) >= MAX_FRAGMENTED:
            self.waiting.pop(next(iter(self.waiting)))
        item = self.waiting.setdefault(key, _Waiting(head + ip.src + ip.dst, self.now, {}))
        item.parts.setdefault(start, raw)
        if not more:
            item.end = start
        whole, complete = self._read(item)
        if not complete:
            return None
        del self.waiting[key]
        return whole

    @staticmethod
    def _read(item: _Waiting) -> tuple[IpPacket | None, bool]:
        """The packet as far as it is known without a gap, and whether that is all of it."""
        body, complete = b"", False
        while not complete and item.parts.get(len(body)):
            complete = item.end == len(body)
            body += item.parts[len(body)]
        if not body or (item.end is not None and not complete and item.end < len(body)):
            return None, False
        four = item.head[0] >> 4 == 4
        size = min(len(body) + 20 * four, 65535).to_bytes(2, "big")
        at = 2 if four else 4
        return _raw_ip(item.head[:at] + size + item.head[at + 2 :] + body), complete

    def unfinished(self) -> list[tuple[int, float, IpPacket]]:
        """What the first fragments say of packets whose other fragments are not in the capture."""
        found = []
        for item in self.waiting.values():
            try:
                ip, _ = self._read(item)
            except BROKEN:
                continue
            if ip is not None:
                found.append((*item.at, ip))
        self.waiting.clear()
        return found


def _payload(ip: IpPacket) -> bytes:
    return getattr(ip, "wire", None) or bytes(ip.data)


def innermost(ip: IpPacket | None, fragments: Fragments) -> IpPacket | None:
    """Follow the tunnels to the last IP packet. None: an incomplete fragment, or no IP."""
    for _ in range(MAX_DEPTH):
        if ip is None or isinstance(ip, Below):
            return ip
        raw = _payload(ip)
        if ip.mf or ip.offset if isinstance(ip, dpkt.ip.IP) else 44 in ip.extension_hdrs:
            ip = fragments.join(ip, raw)
            continue
        try:
            inside = _inner(ip, raw)
        except BROKEN:
            return ip
        if inside is None:
            return ip
        if isinstance(ip.data, dpkt.udp.UDP) and ip.data.dport in (*VXLAN_PORTS, GENEVE_PORT):
            fragments.overlays.append((bytes(ip.src), bytes(ip.dst), ip.data.dport,
                                       fragments.now[0]))
        ip = inside
    return ip
