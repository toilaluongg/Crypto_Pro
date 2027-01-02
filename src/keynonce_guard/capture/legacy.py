"""Old authentication and link protocols whose own cryptography is broken, or missing.

They live outside TLS: Windows logons, remote desktops, routers, access points, RADIUS, database
logons. A password that crosses the wire readable becomes a `Credential`; a protocol whose
cryptography no longer protects becomes a `WeakExchange`. Every reader checks the structure of the
message, not only the port, because ports are reused.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections import defaultdict
from collections.abc import Iterator
from contextlib import suppress

from ..evidence import Fingerprinter
from .cleartext import AUTH_HEADER, Credential
from .keyexchange import WeakExchange
from .layers import BROKEN, wifi_header
from .observations import Context, ObservationSet
from .reader import LinkMessage, UdpDatagram
from .reassembly import Connection, HalfStream

HEAD = 65536
NTLM_BASE64 = re.compile(rb"TlRMTVNTUAAD[A-Za-z0-9+/]{40,}={0,2}")
CRAM = re.compile(rb"(?im)^(?:\S+ AUTHENTICATE|AUTH) CRAM-MD5\r?$")
RSH = re.compile(rb"\d{0,5}\0([\x21-\x7e]{1,32})\0([\x21-\x7e]{1,64})\0([\x20-\x7e]+)\0")
RLOGIN = re.compile(rb"\0([\x21-\x7e]{1,32})\0([\x21-\x7e]{1,32})\0[\x21-\x7e]+/\d+\0")
HSRP_DEFAULT = b"cisco\0\0\0"  # RFC 2281: the value of a router on which nothing was set

# Algorithm numbers of RFC 8624 / RFC 9905 with which a zone must not be signed any more.
DNSSEC_WEAK = {1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA_NSEC3_SHA1", 7: "RSASHA1_NSEC3_SHA1",
               12: "ECC_GOST"}
WEP_SUITES, TKIP_SUITE = {1, 5}, 2


def _u16(data: bytes, at: int) -> int:
    return int.from_bytes(data[at : at + 2], "big")



# Protocols whose password is a short text that an administrator typed into the device.
ROUTING = {"ospf", "rip", "vrrp", "hsrp", "glbp", "bfd"}


class LegacyProtocols:
    """Collects over one capture file set; `exchanges` holds the broken protocols."""

    def __init__(self, fp: Fingerprinter, out: ObservationSet) -> None:
        self.fp, self.out = fp, out
        self.exchanges: list[WeakExchange] = []
        self.wep: dict[tuple, dict[bytes, tuple[int, str, float]]] = defaultdict(dict)

    # ---- output -------------------------------------------------------------------------

    def _weak(self, where: tuple[str, int, str, str], protocol: str, reason: str,
              confirmed: bool, **details: object) -> None:
        file, frame, flow, server = where
        self.exchanges.append(WeakExchange(
            file=file, frame=frame, flow=flow, server=server, protocol=protocol, reason=reason,
            confirmed=confirmed, details=details))

    def _password(self, where: tuple[str, int, str, str], ts: float, protocol: str, kind: str,
                  value: bytes, **verdict: bool) -> None:
        if protocol in ROUTING and not all(32 <= byte < 127 for byte in value.rstrip(b"\0")):
            return  # a damaged packet: people type these passwords into a configuration
        file, frame, flow, server = where
        self.out.credentials.append(Credential(
            Context(file=file, flow=flow, server=server, transport="cleartext", frame=frame,
                    ts=ts, path=f"<{protocol}>"),
            protocol, kind, self.fp.fingerprint("source", value), **verdict))

    # ---- TCP ----------------------------------------------------------------------------

    def tcp(self, conn: Connection) -> None:
        client, server = bytes(conn.to_server.data[:HEAD]), bytes(conn.to_client.data[:HEAD])
        port = conn.server[1]

        def where(half: HalfStream, offset: int) -> tuple[str, int, str, str]:
            return conn.file, half.frame_at(offset), conn.flow, f"{conn.server[0]}:{port}"

        def weak(offset: int, protocol: str, reason: str, confirmed: bool, half=conn.to_server,
                 **details: object) -> None:
            self._weak(where(half, offset), protocol, reason, confirmed, **details)

        def password(offset: int, protocol: str, kind: str, value: bytes, **verdict: bool) -> None:
            self._password(where(conn.to_server, offset), conn.to_server.time_at(offset),
                           protocol, kind, value, **verdict)

        answers = _smb_answers(conn.to_client, server)

        def unused(offset: int, half: HalfStream = conn.to_server) -> str:
            frame = half.frame_at(offset)  # the first answer after this logon belongs to it
            return next((why for at, why in answers if at > frame), "")

        for half, data in ((conn.to_server, client), (conn.to_client, server)):  # the capture may
            for offset, reason, confirmed in _ntlm(data):  # start in the middle: both directions
                if confirmed and unused(offset, half):
                    reason, confirmed = unused(offset, half), False
                weak(offset, "ntlm", reason, confirmed, half)
        for offset, reason, value in _smb1_logons(client, server):
            if reason.endswith("_DES") and unused(offset):
                weak(offset, "ntlm", unused(offset), False)
            elif reason:
                weak(offset, "ntlm", reason, reason != "NTLMV2_RESPONSE_OPEN_TO_GUESSING")
            else:
                password(offset, "smb", "SMB1_PASSWORD_CLEARTEXT", value)
        if server.startswith(b"RFB 00") and client.startswith(b"RFB 00"):
            chosen = (int.from_bytes(server[12:16], "big") if client[8:11] == b"003"
                      else client[12] if len(client) > 12 else 0)
            if chosen == 16 and client[8:11] != b"003":
                chosen = _tight(client, server)
            if chosen == 1:
                weak(12, "vnc", "VNC_WITHOUT_AUTHENTICATION_OR_ENCRYPTION", True)
            elif chosen == 2:
                weak(12, "vnc", "VNC_AUTHENTICATION_DES_8_CHARACTERS", True)
        if client.startswith(b"\x03\x00") and server.startswith(b"\x03\x00"):
            at = server.find(b"\x02\x0c")  # SC_SECURITY of MS-RDPBCGR 2.2.1.4.3
            method = int.from_bytes(server[at + 4 : at + 8], "little") if at >= 0 else 0
            if at >= 0 and 8 <= int.from_bytes(server[at + 2 : at + 4], "little") <= 4096 and (
                    method in (1, 2, 8, 16)):
                weak(at, "rdp", "RDP_STANDARD_SECURITY_3DES" if method == 16
                     else f"RDP_STANDARD_SECURITY_RC4_{ {1: 40, 2: 128, 8: 56}[method]}", True,
                     conn.to_client)
        if b"R\0\0\0\x0c\0\0\0\x05" in server and b"p\0\0\0\x28md5" in client:
            weak(client.find(b"p\0\0\0\x28md5"), "postgresql",
                 "POSTGRES_MD5_RESPONSE_OPEN_TO_GUESSING", False)
        switched = server.find(b"\xfemysql_native_password\0")
        if _mysql_native(client, server) or server[4:5] == b"\x0a" and switched > 0:
            weak(0, "mysql", "MYSQL_NATIVE_SHA1_RESPONSE_OPEN_TO_GUESSING", False)
        cram = CRAM.search(client)
        if cram:
            weak(cram.start(), "sasl", "CRAM_MD5_RESPONSE_OPEN_TO_GUESSING", False)
        self._tacacs(client, port, weak, password)
        if not client:  # a capture that saw the answers only
            self._tacacs(server, port, lambda *found: weak(*found, conn.to_client),
                         lambda at, name, kind, _: None)
        # rcmd(3), rexec(3): the server starts with a zero byte, or with 1 and an error message
        taken = bool(server) and server[:1] != b"\x01"
        trusted = ("R_COMMAND_TRUSTS_ADDRESS_WITHOUT_ENCRYPTION" if taken else
                   "R_COMMAND_NOT_ACCEPTED_IN_CAPTURE")
        if port == 514 and RSH.match(client):
            weak(0, "rsh", trusted, taken)
        if port == 513 and RLOGIN.match(client):
            weak(0, "rlogin", trusted, taken)
        if port == 512 and RSH.match(client):
            password(0, "rexec", "REXEC_PASSWORD_CLEARTEXT", RSH.match(client)[2],
                     answered=bool(server), refused=bool(server) and not taken)
        for offset, protocol, value in _plain_logons(client):
            password(offset, protocol, f"{protocol.upper()}_SASL_PLAIN_CLEARTEXT", value)
        if port == 53:
            at = 0
            while at + 14 < len(server):
                size = _u16(server, at)
                with suppress(*BROKEN):
                    self._dnssec(server[at + 2 : at + 2 + size], where(conn.to_client, at))
                at += 2 + size

    @staticmethod
    def _tacacs(client: bytes, port: int, weak, password) -> None:
        at, seen = 0, set()  # one connection may carry several sessions (RFC 8907 4.3)
        while port == 49 and at + 12 < len(client):
            size = int.from_bytes(client[at + 8 : at + 12], "big")
            if client[at] not in (0xC0, 0xC1) or client[at + 1] not in (1, 2, 3) or size > HEAD:
                return
            clear = client[at + 3] & 1
            if clear not in seen:
                seen.add(clear)
                if clear:
                    # encryption switched off: the whole session, login included, is readable
                    weak(at, "tacacs", "TACACS_UNENCRYPTED_FLAG_CLEARTEXT", False)
                else:
                    weak(at, "tacacs", "TACACS_MD5_OBFUSCATION_RFC8907", False)
            at += 12 + size

    # ---- UDP ----------------------------------------------------------------------------

    def udp(self, datagrams: list[UdpDatagram]) -> None:
        for item in datagrams:
            data, ports = item.payload, {item.sport, item.dport}
            server = f"{item.dst}:{item.dport}"
            where = (item.file, item.frame, f"{item.src}:{item.sport}->{server}", server)
            if len(data) < 12:
                continue
            try:
                if 1985 in ports or 2029 in ports:
                    self._hsrp(data, where, item.ts)
                elif 3222 in ports:
                    self._glbp(data, where, item.ts)
                elif item.dport == 520 and data[1] == 2 and data[4:6] == b"\xff\xff":
                    if _u16(data, 6) == 2:
                        self._password(where, item.ts, "rip", "RIP_PASSWORD_CLEARTEXT", data[8:24])
                    elif _u16(data, 6) == 3 and len(data) >= 16 and data[11] in (16, 20):
                        self._weak(where, "rip", "ROUTING_KEYED_MD5_RFC6151", False)
                elif item.dport in (3784, 3785, 4784):
                    self._bfd(data, where, item.ts)
                elif 123 in ports:
                    if len(data) == 68 and data[0] & 7 in (1, 2, 3, 4) and any(data[48:52]) and (
                            any(data[52:])):
                        self._weak(where, "ntp", "NTP_KEYED_MD5_RFC8573", False)
                elif item.dport in (1812, 1645) and data[0] == 1:
                    self._radius(data, where)
                elif 53 in ports or 5353 in ports:
                    name = f"{item.src}:{item.sport}"
                    self._dnssec(data, (item.file, item.frame, where[2], name))
                elif ports & {2123, 3386}:
                    self._gtp_pap(item, where)
                elif b"SIP/2.0" in data[:2048]:
                    sip = AUTH_HEADER.search(data)
                    if sip and data[:7] != b"SIP/2.0":
                        self._password(where, item.ts, "sip",
                                       f"HTTP_{sip[1].decode().upper()}_AUTH_CLEARTEXT", sip[2])
            except BROKEN:
                continue

    def _gtp_pap(self, item: UdpDatagram, where) -> None:
        """The logon to an access point name travels in the protocol options of GTP-C."""
        for match in re.finditer(rb"\xc0\x23(.)(?=\x01.\0(.))", item.payload, re.DOTALL):
            if match[1] == match[2]:
                self._pap(item.payload[match.end() : match.end() + match[1][0]], where, item.ts)

    def _hsrp(self, data: bytes, where, ts: float) -> None:
        at = 0
        if data[0] == 0 and data[1] <= 2 and len(data) >= 20:
            text, at = data[8:16], 20
            if any(text):
                self._hsrp_text(text, where, ts)
        while at + 2 <= len(data):
            kind, size = data[at], data[at + 1]
            body = data[at + 2 : at + 2 + size]
            if kind == 3 and len(body) == 8:
                self._hsrp_text(body, where, ts)
            elif kind == 4 and size == 28:
                self._weak(where, "hsrp", "ROUTING_KEYED_MD5_RFC6151", False)
            at += 2 + size

    def _hsrp_text(self, text: bytes, where, ts: float) -> None:
        if text == HSRP_DEFAULT:
            self._weak(where, "hsrp", "HSRP_DEFAULT_PASSWORD_CISCO", True)
        else:
            self._password(where, ts, "hsrp", "HSRP_PASSWORD_CLEARTEXT", text)

    def _glbp(self, data: bytes, where, ts: float) -> None:
        at = 12
        while at + 4 <= len(data) and data[at + 1] >= 2:
            if data[at] == 3 and data[at + 2] == 1:
                self._password(where, ts, "glbp", "GLBP_PASSWORD_CLEARTEXT",
                               data[at + 4 : at + data[at + 1]])
            elif data[at] == 3 and data[at + 2] in (2, 3):
                self._weak(where, "glbp", "ROUTING_KEYED_MD5_RFC6151", False)
            at += data[at + 1]

    def _bfd(self, data: bytes, where, ts: float) -> None:
        if data[0] >> 5 != 1 or not data[1] & 4 or data[3] > len(data) or len(data) < 28:
            return
        if data[24] == 1:
            self._password(where, ts, "bfd", "BFD_PASSWORD_CLEARTEXT", data[27 : 24 + data[25]])
        elif data[24] in (2, 3):
            self._weak(where, "bfd", "ROUTING_KEYED_MD5_RFC6151", False)

    def _radius(self, data: bytes, where) -> None:
        size, at, seen = _u16(data, 2), 20, set()
        if not 20 <= size <= len(data):
            return
        while at + 2 <= size:
            if data[at + 1] < 2 or at + data[at + 1] > size:
                return  # not RADIUS, or damaged: nothing can be said about what is missing
            seen.add(data[at])
            at += data[at + 1]
        if seen and 80 not in seen:
            self._weak(where, "radius", "RADIUS_WITHOUT_MESSAGE_AUTHENTICATOR_CVE_2024_3596", False,
                       carries_password=2 in seen)

    def _dnssec(self, data: bytes, where) -> None:
        if b"\0\x30\0\x01" not in data and b"\0\x2e\0\x01" not in data and (
                b"\0\x18\0\x01" not in data):  # SIG of RFC 2535 is read like RRSIG
            return
        if len(data) < 12 or not data[2] & 0x80:
            return
        at = 12
        for _ in range(_u16(data, 4)):
            at = _dns_name(data, at) + 4
        for _ in range(min(_u16(data, 6) + _u16(data, 8), 200)):
            at = _dns_name(data, at)
            kind, size, rdata = _u16(data, at), _u16(data, at + 8), data[at + 10 :]
            number = (rdata[3] if kind == 48 and size > 4 and len(rdata) >= 4
                      else rdata[2] if kind in (24, 46) and size > 18 and len(rdata) >= 3 else 0)
            if number in DNSSEC_WEAK:
                self._weak(where, "dnssec", f"DNSSEC_SIGNED_WITH_{DNSSEC_WEAK[number]}", False)
            at += 10 + size

    # ---- below UDP and TCP ----------------------------------------------------------------

    def link(self, messages: list[LinkMessage]) -> None:
        for item in messages:
            if item.kind == "snmp":  # cleartext.py
                continue
            where = (item.file, item.frame, f"{item.src}->{item.dst}", item.dst)
            try:
                {"ospf": self._ospf, "vrrp": self._vrrp, "eigrp": self._eigrp, "pap": self._pap,
                 "chap": self._chap, "wifi": self._wifi,
                 "eapol": self._eapol, "tcp-md5": self._tcp_md5,
                 }[item.kind](item.payload, where, item.ts)
            except BROKEN:
                continue

    def _ospf(self, data: bytes, where, ts: float) -> None:
        if len(data) < 24 or data[0] != 2 or not 1 <= data[1] <= 5:
            return
        if _u16(data, 14) == 1 and any(data[16:24]):
            self._password(where, ts, "ospf", "OSPF_PASSWORD_CLEARTEXT", data[16:24])
        elif _u16(data, 14) == 2 and data[19] == 16:
            self._weak(where, "ospf", "ROUTING_KEYED_MD5_RFC6151", False)

    def _vrrp(self, data: bytes, where, ts: float) -> None:
        at = 8 + 4 * data[3]
        if data[0] == 0x21 and data[4] == 1 and any(data[at : at + 8]):
            self._password(where, ts, "vrrp", "VRRP_PASSWORD_CLEARTEXT", data[at : at + 8])

    def _eigrp(self, data: bytes, where, _ts: float) -> None:
        if data[0] == 2 and data[20:22] == b"\0\x02" and _u16(data, 24) == 2:
            self._weak(where, "eigrp", "ROUTING_KEYED_MD5_RFC6151", False)

    def _pap(self, data: bytes, where, ts: float) -> None:
        if data[0] != 1 or _u16(data, 2) > len(data):
            return
        at = 5 + data[4]
        secret = data[at + 1 : at + 1 + data[at]]
        if secret and at + 1 + data[at] <= _u16(data, 2):
            self._password(where, ts, "ppp", "PPP_PAP_PASSWORD_CLEARTEXT", secret)

    def _chap(self, data: bytes, where, _ts: float) -> None:
        if data[0] == 2 and 5 + data[4] <= _u16(data, 2) <= len(data):
            if data[4] == 49:  # RFC 2433 and RFC 2759
                self._weak(where, "ppp", "MS_CHAP_RESPONSE_DES", True)
            elif data[4] == 16:
                self._weak(where, "ppp", "CHAP_MD5_RESPONSE_OPEN_TO_GUESSING", False)

    def _tcp_md5(self, _data: bytes, where, _ts: float) -> None:
        self._weak(where, "tcp", "TCP_MD5_SIGNATURE_OBSOLETE_RFC5925", False)

    def _eapol(self, data: bytes, where, _ts: float) -> None:
        """The key frames of a handshake name the cipher, also where no beacon was recorded.

        Logons over EAPOL are read in eap.py.
        """
        if data[1] != 3:
            return
        file, frame, flow, server = where
        info, offered = _u16(data, 5), set()
        if data[4] in (2, 254) and info & 0x1100 == 0x100:  # key data is readable: cipher list
            offered = _wifi_suites(data[99 : 99 + _u16(data, 97)])
        if data[4] == 1:  # RC4 key descriptor: 802.1X with changing WEP keys
            network = flow.split("->")[0], "WIFI_NETWORK_USES_WEP_RC4"
        elif TKIP_SUITE in offered or data[4] in (2, 254) and info & 0x10F == 0x109:
            # version 1 (RC4 and HMAC-MD5) is for pairwise TKIP alone (IEEE 802.11, 12.7.2)
            network = flow.split("->")[0] if info & 0x80 else server, "WIFI_NETWORK_ACCEPTS_TKIP_RC4"
        else:
            return
        self._weak((file, frame, flow, network[0]), "wifi", network[1], True)

    def _wifi(self, data: bytes, where, ts: float) -> None:
        file, frame, flow, _ = where
        kind, subtype = data[0] >> 2 & 3, data[0] >> 4
        if kind == 0 and subtype in (8, 5):  # beacon and probe response name the network
            pairwise = _wifi_suites(data[36:])
            network = (file, frame, flow, data[16:22].hex(":"))
            if TKIP_SUITE in pairwise:
                self._weak(network, "wifi", "WIFI_NETWORK_ACCEPTS_TKIP_RC4", True)
            if WEP_SUITES & pairwise:
                self._weak(network, "wifi", "WIFI_NETWORK_USES_WEP_RC4", True)
            return
        if kind == 0 and subtype == 11 and data[1] & 0x40:  # the answer to a shared key challenge
            self._weak((file, frame, flow, data[16:22].hex(":")), "wifi",
                       "WIFI_FRAME_ENCRYPTED_WITH_WEP_RC4", True)
            return
        if kind != 2 or subtype & 4 or not data[1] & 0x40:
            return
        size = wifi_header(data)
        if len(data) < size + 12 or data[size + 3] & 0x20:  # extended IV: TKIP, CCMP or GCMP
            return
        network = data[[16, 4, 10, 4][data[1] & 3] :][:6].hex(":")
        at = (file, frame, flow, network)
        self._weak(at, "wifi", "WIFI_FRAME_ENCRYPTED_WITH_WEP_RC4", True)
        vector, body = data[size : size + 4], hashlib.sha256(data[size + 4 :]).digest()
        seen = self.wep[file, network, data[10:16]]
        key = vector[:3] + bytes([vector[3] >> 6])
        if key in seen and seen[key] != body:
            self._weak(at, "wifi", "WEP_IV_REPEATED_SAME_KEYSTREAM", True,
                       nonce_fingerprint=self.fp.fingerprint("nonce", key))
        seen.setdefault(key, body)


def _dns_name(data: bytes, at: int) -> int:
    """The offset behind a name. A pointer (RFC 1035, 4.1.4) ends it."""
    while data[at]:
        if data[at] >= 0xC0:
            return at + 2
        at += 1 + data[at]
    return at + 1


def _wifi_suites(body: bytes) -> set[int]:
    """Cipher suites that a network offers, from its RSN (48) and WPA (221) elements."""
    found: set[int] = set()
    at = 0
    while at + 2 <= len(body):
        kind, value = body[at], body[at + 2 : at + 2 + body[at + 1]]
        at += 2 + body[at + 1]
        if kind == 221 and value[:4] == b"\0\x50\xf2\x01":
            value = value[4:]
        elif kind != 48:
            continue
        if len(value) < 8:
            continue
        count = int.from_bytes(value[6:8], "little")
        found.add(value[5])
        found |= {value[8 + 4 * n + 3] for n in range(count) if 8 + 4 * n + 3 < len(value)}
    return found


def _tight(client: bytes, server: bytes) -> int:
    """The logon chosen inside the Tight security type: 2 is the DES challenge."""
    at = 13 + server[12]
    tunnels = int.from_bytes(server[at : at + 4], "big")
    at = 17 if tunnels else 13
    return int.from_bytes(client[at : at + 4], "big") if len(client) >= at + 4 else 0


def _ntlm(data: bytes) -> Iterator[tuple[int, str, bool]]:
    """AUTHENTICATE messages (MS-NLMP 2.2.1.3), as bytes or as base64 in HTTP and mail."""
    messages = [(m.start(), data[m.start() : m.start() + 4096])
                for m in re.finditer(rb"NTLMSSP\0\x03\0\0\0", data)]
    for match in NTLM_BASE64.finditer(data):
        text = match[0].rstrip(b"=")
        try:
            messages.append((match.start(), base64.b64decode(text + b"=" * (-len(text) % 4))))
        except (binascii.Error, ValueError):
            continue
    for offset, message in messages[:50]:
        size = int.from_bytes(message[20:22], "little")
        if len(message) < 64 or not 24 <= size <= 4096:  # 0 or 1: an anonymous logon
            continue
        if size == 24:
            yield offset, "NTLMV1_RESPONSE_DES", True
        else:
            yield offset, "NTLMV2_RESPONSE_OPEN_TO_GUESSING", False


SMB_ANSWER = re.compile(
    rb"\xfeSMB\x40\0..(.{4})\x01\0(?=.{50}(?:\x09\0(.))?)|"
    rb"\xffSMB\x73(.{4})[\x80-\xff](?=.{22}(?:[\x03\x04].{4}(.))?)", re.DOTALL)
MORE_PROCESSING = 0xC0000016


def _smb_answers(half: HalfStream, server: bytes) -> list[tuple[int, str]]:
    """(frame, why the logon opened no account) of every final answer to a session setup. The
    guest flag is bit 0 of SessionFlags (MS-SMB2 2.2.6) and of Action (MS-CIFS 2.2.4.53.2)."""
    found = []
    for match in SMB_ANSWER.finditer(server):
        state = int.from_bytes(match[1] or match[3], "little")
        flags = match[2] or match[4]
        if state != MORE_PROCESSING:
            found.append((half.frame_at(match.start()),
                          "NTLM_RESPONSE_REFUSED_BY_SERVER" if state >> 30 == 3 else
                          "NTLM_LOGON_TAKEN_AS_GUEST" if flags and flags[0] & 1 else ""))
    return found


def _smb1_logons(client: bytes, server: bytes) -> Iterator[tuple[int, str, bytes]]:
    """SESSION_SETUP_ANDX without extended security (MS-CIFS 2.2.4.53): (offset, reason, value)."""
    mode = re.search(rb"\xffSMB\x72.{27}\x11.{2}(.)", server, re.DOTALL)
    for match in list(re.finditer(rb"\xffSMB\x73.{27}\x0d", client, re.DOTALL))[:20]:
        at = match.start()
        ansi = int.from_bytes(client[at + 47 : at + 49], "little")
        unicode_ = int.from_bytes(client[at + 49 : at + 51], "little")
        secret = client[at + 61 : at + 61 + ansi + unicode_]
        if len(secret) != ansi + unicode_ or not any(secret):
            continue
        if mode and not mode[1][0] & 2:
            yield at, "", secret
        elif unicode_ == 24:
            yield at, "NTLMV1_RESPONSE_DES", b""
        elif unicode_ > 24:
            yield at, "NTLMV2_RESPONSE_OPEN_TO_GUESSING", b""
        elif ansi == 24:
            yield at, "LM_RESPONSE_DES", b""


def _mysql_native(client: bytes, server: bytes) -> bool:
    """The 20-byte SHA-1 answer to the greeting of a MySQL or MariaDB server, sent without TLS."""
    if server[3:5] != b"\0\x0a" or len(client) < 40 or client[3] != 1 or not client[5] & 2:
        return False
    if client[5] & 8:  # CLIENT_SSL: what follows is a handshake
        return False
    end = client.find(b"\0", 36)
    if end < 0 or client[end + 1 : end + 2] != b"\x14":
        return False
    named = re.search(rb"(mysql_\w+|caching_\w+|client_\w+|sha256_password)\0", client[end + 22 :])
    return not named or named[1] == b"mysql_native_password"


def _plain_logons(client: bytes) -> Iterator[tuple[int, str, bytes]]:
    """SASL PLAIN of AMQP 0-9-1 (connection.start-ok) and of the CQL protocol of Cassandra."""
    for protocol, pattern in (("amqp", rb"\x05PLAIN(....)\0"),
                              ("cassandra", rb"[\x03-\x05]...\x0f....(....)\0")):
        for match in list(re.finditer(pattern, client, re.DOTALL))[:5]:
            size = int.from_bytes(match[1], "big")
            value = client[match.end() - 1 : match.end() - 1 + size]
            parts = value.split(b"\0")
            if size == len(value) and len(parts) == 3 and parts[1] and parts[2]:
                yield match.start(), protocol, parts[2]
