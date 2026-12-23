"""Algorithms that IPsec (IKE) and Kerberos really agree on, read from the unencrypted parts.

What counts as weak, and why:
- IKEv2: RFC 8247 (DES, HMAC-MD5 and DH group 1/22 must not be used, group 2 and 5 should not) and
  NIST SP 800-131A Rev. 2 (3DES disallowed after 2023, DH below 2048 bits disallowed).
- IKEv1: deprecated by RFC 9395. Aggressive mode with a pre-shared key sends a hash of that key
  in the clear, which allows an offline guess (CVE-2002-1623).
- Kerberos: RFC 6649 (DES, RC4-EXP) and RFC 8429 (3DES, RC4-HMAC). A service ticket under RC4 is
  what Kerberoasting collects (ATT&CK T1558.003).
The choice of the responder is judged. An offer is only a hint, used when no answer was captured.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from .reader import UdpDatagram
from .reassembly import Connection

IKE_PORTS = (500, 4500)
KERBEROS_PORT = 88
MAX_PAYLOADS = 64
MAX_AP_REQ_SCAN = 4 * 1024 * 1024
# AP-REQ ::= [APPLICATION 14] SEQUENCE { pvno [0] 5, msg-type [1] 14, ... }
AP_REQ = re.compile(rb"\x6e\x82..\x30\x82..\xa0\x03\x02\x01\x05\xa1\x03\x02\x01\x0e", re.DOTALL)
NEGOTIATE = re.compile(rb"(?i)authorization: *(?:negotiate|kerberos) +([A-Za-z0-9+/]{100,}={0,2})")

V1_CIPHERS = {1: "DES", 2: "IDEA", 3: "BLOWFISH", 4: "RC5", 5: "3DES", 6: "CAST"}
V1_PRESHARED = {1, 65001, 65002}  # PSK, and XAUTH with a PSK
V2_CIPHERS = {1: "DES", 2: "DES", 3: "3DES", 4: "RC5", 5: "IDEA", 6: "CAST", 7: "BLOWFISH",
              8: "3IDEA", 9: "DES", 11: "NULL"}
WEAK_GROUPS = {1: 768, 2: 1024, 5: 1536, 22: 1024}
KERBEROS_ETYPES = {1: "DES", 2: "DES", 3: "DES", 5: "3DES", 7: "3DES", 16: "3DES", 23: "RC4",
                   24: "RC4_EXPORT"}


@dataclass(frozen=True)
class WeakExchange:
    protocol: str
    reason: str
    server: str
    file: str
    frame: int
    flow: str
    confirmed: bool = True
    details: dict[str, Any] = field(default_factory=dict)


class _Bad(ValueError):
    pass


def _u16(data: bytes, at: int) -> int:
    if at + 2 > len(data):
        raise _Bad
    return int.from_bytes(data[at : at + 2], "big")


def _chain(data: bytes, first: int) -> Iterator[tuple[int, bytes]]:
    """ISAKMP payloads: next type, one byte, length, body."""
    pos, kind = 0, first
    for _ in range(MAX_PAYLOADS):
        if kind == 0:
            return
        size = _u16(data, pos + 2)
        if size < 4 or pos + size > len(data):
            raise _Bad
        yield kind, data[pos + 4 : pos + size]
        kind = data[pos]
        pos += size


def _v1_transforms(sa: bytes) -> Iterator[dict[int, int]]:
    """Attributes of every transform in an IKEv1 phase 1 security association (RFC 2408, 2409)."""
    for kind, proposal in _chain(sa[8:], 2):
        if kind != 2 or len(proposal) < 4:
            raise _Bad
        for _, transform in _chain(proposal[4 + proposal[2] :], 3 if proposal[3] else 0):
            attributes: dict[int, int] = {}
            pos = 4
            while pos + 4 <= len(transform):
                name, value = _u16(transform, pos), _u16(transform, pos + 2)
                pos += 4
                if name & 0x8000:
                    attributes[name & 0x7FFF] = value
                else:
                    attributes[name] = int.from_bytes(transform[pos : pos + value], "big")
                    pos += value
            yield attributes


def _v2_transforms(sa: bytes) -> Iterator[tuple[int, int]]:
    """(transform type, id) of an IKEv2 security association (RFC 7296, section 3.3)."""
    pos = 0
    for _ in range(MAX_PAYLOADS):
        size = _u16(sa, pos + 2)
        if size < 8 or pos + size > len(sa):
            raise _Bad
        inner = pos + 8 + sa[pos + 6]
        for _ in range(sa[pos + 7]):
            length = _u16(sa, inner + 2)
            if length < 8 or inner + length > pos + size:
                raise _Bad
            yield sa[inner + 4], _u16(sa, inner + 6)
            inner += length
        if sa[pos] == 0:
            return
        pos += size


def _judge_v1(transforms: list[dict[int, int]], aggressive: bool) -> set[str]:
    found = {"IKEV1_DEPRECATED_RFC9395"}
    for values in transforms:
        if values.get(1) in V1_CIPHERS:
            found.add(f"IKE_CIPHER_{V1_CIPHERS[values[1]]}")
        if values.get(2) == 1:
            found.add("IKE_HASH_MD5")
        if values.get(4) in WEAK_GROUPS:
            found.add(f"IKE_DH_BELOW_2048_GROUP_{values[4]}")
        if aggressive and values.get(3) in V1_PRESHARED:
            found.add("IKEV1_AGGRESSIVE_MODE_PSK_HASH_EXPOSED")
    return found


def _judge_v2(transforms: list[tuple[int, int]]) -> set[str]:
    found = set()
    for kind, number in transforms:
        if kind == 1 and number in V2_CIPHERS:
            found.add(f"IKE_CIPHER_{V2_CIPHERS[number]}")
        elif kind == 2 and number == 1:
            found.add("IKE_PRF_MD5")
        elif kind == 3 and number in (1, 3, 4, 6):
            found.add("IKE_INTEGRITY_MD5_OR_DES")
        elif kind == 4 and number in WEAK_GROUPS:
            found.add(f"IKE_DH_BELOW_2048_GROUP_{number}")
    return found


def _ike_message(data: bytes) -> tuple[bool, set[str], str] | None:
    """(is an answer, weaknesses, version) of a message that carries an SA payload."""
    if len(data) < 28 or int.from_bytes(data[24:28], "big") > len(data) + 4:
        return None
    major, exchange, flags = data[17] >> 4, data[18], data[19]
    try:
        for kind, body in _chain(data[28:], data[16]):
            if major == 1 and exchange in (2, 4) and not flags & 1 and kind == 1:
                return any(data[8:16]), _judge_v1(list(_v1_transforms(body)), exchange == 4), "1"
            if major == 2 and exchange == 34 and kind == 33:
                if flags & 0x20 and not any(data[8:16]):
                    return None  # an answer must carry the SPI of the responder
                return bool(flags & 0x20), _judge_v2(list(_v2_transforms(body))), "2"
    except (_Bad, IndexError):
        return None
    return None


def _is_ikev1(data: bytes) -> bool:
    """A later message: both SPIs, an exchange of RFC 2408 or RFC 2409 and an exact length."""
    return (len(data) >= 28 and data[17] >> 4 == 1 and data[18] in (2, 4, 5, 32, 33)
            and any(data[:8]) and any(data[8:16])
            and int.from_bytes(data[24:28], "big") == len(data))


def analyze_ike(datagrams: list[UdpDatagram]) -> list[WeakExchange]:
    offers: dict[tuple, tuple[UdpDatagram, set[str], str]] = {}
    answers: dict[tuple, tuple[UdpDatagram, set[str], str]] = {}
    later: dict[tuple, tuple[UdpDatagram, set[str], str]] = {}
    for item in datagrams:
        if item.sport not in IKE_PORTS and item.dport not in IKE_PORTS:
            continue
        data = item.payload[4:] if item.payload[:4] == b"\0\0\0\0" else item.payload
        read = _ike_message(data)
        if read is None:
            if _is_ikev1(data):  # the capture began after the proposal
                later.setdefault((item.file, frozenset({item.src, item.dst})), (
                    item, {"IKEV1_DEPRECATED_RFC9395"}, "1"))
            continue
        is_answer, weak, version = read
        client = (item.dst, item.dport) if is_answer else (item.src, item.sport)
        server = (item.src, item.sport) if is_answer else (item.dst, item.dport)
        key = (item.file, client, server, data[:8])
        (answers if is_answer else offers).setdefault(key, (item, weak, version))
    known = {(k[0], frozenset({k[1][0], k[2][0]})) for k in [*answers, *offers]}
    for pair, message in later.items():
        if pair not in known:
            item = message[0]
            offers[(item.file, (item.src, item.sport), (item.dst, item.dport), b"")] = message
    found = []
    for key, (item, weak, version) in [*answers.items(),
                                       *((k, v) for k, v in offers.items() if k not in answers)]:
        _, client, server, _ = key
        for reason in sorted(weak):
            found.append(WeakExchange(
                "IKE", reason, f"{server[0]}:{server[1]}", item.file, item.frame,
                f"{client[0]}:{client[1]}->{server[0]}:{server[1]}",
                key in answers and reason != "IKEV1_DEPRECATED_RFC9395",
                {"ike_version": version, "answered": key in answers}))
    return found


def _tlv(data: bytes, pos: int, tag: int | None = None) -> tuple[int, bytes, int]:
    """(tag, content, next position) of one DER element with a one-byte tag."""
    if pos + 2 > len(data):
        raise _Bad
    kind, size, pos = data[pos], data[pos + 1], pos + 2
    if size & 0x80:
        count = size & 0x7F
        if not 1 <= count <= 3 or pos + count > len(data):
            raise _Bad
        size, pos = int.from_bytes(data[pos : pos + count], "big"), pos + count
    if pos + size > len(data) or tag is not None and kind != tag:
        raise _Bad
    return kind, data[pos : pos + size], pos + size


def _fields(data: bytes) -> dict[int, bytes]:
    """Content of the [n] fields of a SEQUENCE."""
    _, body, _ = _tlv(data, 0, 0x30)
    out: dict[int, bytes] = {}
    pos = 0
    while pos < len(body):
        kind, content, pos = _tlv(body, pos)
        out[kind & 0x1F] = content
    return out


def _integer(data: bytes) -> int:
    return int.from_bytes(_tlv(data, 0, 0x02)[1], "big", signed=True)


def _ticket(data: bytes) -> tuple[int, str]:
    """(etype, service) of a Ticket (RFC 4120, section 5.3)."""
    ticket = _fields(_tlv(data, 0, 0x61)[1])
    names = _tlv(_fields(ticket[2])[1], 0, 0x30)[1]
    parts, pos = [], 0
    while pos < len(names) and len(parts) < 8:
        _, text, pos = _tlv(names, pos)
        parts.append(text.decode("utf-8", "replace"))
    return _integer(_fields(ticket[3])[0]), "/".join(parts)[:80]


def _kdc_reply(data: bytes) -> tuple[int, int, str] | None:
    """(ticket etype, reply etype, service) of an AS-REP or TGS-REP (RFC 4120, section 5.4.2)."""
    try:
        kind, body, _ = _tlv(data, 0)
        if kind not in (0x6B, 0x6D):
            return None
        reply = _fields(body)
        if _integer(reply[0]) != 5 or _integer(reply[1]) not in (11, 13):
            return None
        etype, service = _ticket(reply[5])
        return etype, _integer(_fields(reply[6])[0]), service
    except (_Bad, KeyError, IndexError):
        return None


def _judge_reply(data: bytes, server: str, file: str, frame: int, flow: str
                 ) -> Iterator[WeakExchange]:
    read = _kdc_reply(data)
    if read is None:
        return
    for name, etype in (("TICKET", read[0]), ("REPLY", read[1])):
        if etype in KERBEROS_ETYPES:
            yield WeakExchange("Kerberos", f"KERBEROS_{name}_ENCRYPTED_WITH_"
                               f"{KERBEROS_ETYPES[etype]}", server, file, frame, flow,
                               details={"service": read[2], "etype": etype})


def analyze_kerberos_udp(datagrams: list[UdpDatagram]) -> list[WeakExchange]:
    return [found for item in datagrams if item.sport == KERBEROS_PORT
            for found in _judge_reply(
                item.payload, f"{item.src}:{item.sport}", item.file, item.frame,
                f"{item.dst}:{item.dport}->{item.src}:{item.sport}")]


def analyze_kerberos_tcp(conn: Connection) -> list[WeakExchange]:
    """Every message has a length of four bytes in front (RFC 4120, section 7.2.2)."""
    if conn.server[1] != KERBEROS_PORT:
        return []
    data, pos, found = conn.to_client.data, 0, []
    for _ in range(1000):
        if pos + 4 > len(data):
            break
        size = int.from_bytes(data[pos : pos + 4], "big")
        if size > 1 << 20:
            break
        found += _judge_reply(bytes(data[pos + 4 : pos + 4 + size]),
                              f"{conn.server[0]}:{conn.server[1]}", conn.file,
                              conn.to_client.frame_at(pos), conn.flow)
        pos += 4 + size
    return found


def analyze_kerberos_service(conn: Connection) -> list[WeakExchange]:
    """Tickets that a client shows to a service: AP-REQ inside SMB, LDAP or HTTP Negotiate."""
    if conn.server[1] == KERBEROS_PORT:
        return []
    data = bytes(conn.to_server.data[:MAX_AP_REQ_SCAN])
    blobs = [(0, data)]
    for match in NEGOTIATE.finditer(data):
        try:
            blobs.append((match.start(), base64.b64decode(match[1] + b"=" * (-len(match[1]) % 4))))
        except binascii.Error:
            continue
    found = []
    for offset, blob in blobs:
        for match in AP_REQ.finditer(blob):
            try:
                etype, service = _ticket(_fields(_tlv(blob, match.start(), 0x6E)[1])[3])
            except (_Bad, KeyError, IndexError):
                continue
            if etype in KERBEROS_ETYPES:
                found.append(WeakExchange(
                    "Kerberos", f"KERBEROS_TICKET_ENCRYPTED_WITH_{KERBEROS_ETYPES[etype]}",
                    f"{conn.server[0]}:{conn.server[1]}", conn.file,
                    conn.to_server.frame_at(offset or match.start()), conn.flow,
                    details={"service": service, "etype": etype}))
    return found


def snmp_community(payload: bytes, strict: bool = False) -> bytes | None:
    """Community of an SNMP v1/v2c message (RFC 1157, RFC 1901): it is the password, unprotected.
    `strict`: nothing but the bytes says that this is SNMP, so all of them must fit."""
    try:
        _, body, size = _tlv(payload, 0, 0x30)
        _, version, pos = _tlv(body, 0, 0x02)
        if strict and size != len(payload):
            return None
        if version not in (b"\0", b"\1"):
            return None
        _, community, pos = _tlv(body, pos, 0x04)
        kind, request, end = _tlv(body, pos)
        if strict:
            if end != len(body) or not (community.isascii() and community.decode().isprintable()):
                return None
            if kind == 0xA4:  # RFC 1157 4.1.6: the trap starts with the enterprise
                _tlv(request, 0, 0x06)
            else:  # request id, error status and index, then the list of variables
                at = 0
                for tag in (0x02, 0x02, 0x02, 0x30):
                    _, _, at = _tlv(request, at, tag)
                if at != len(request):
                    return None
    except _Bad:
        return None
    return community if community and 0xA0 <= kind <= 0xA8 else None
