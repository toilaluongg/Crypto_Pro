"""What real captures of other people showed to be missing: mixed clocks, tunnels, TLS upgrades,
port reuse, IKE, Kerberos, SNMP and more password forms.

The defects were found on the test captures of nDPI and Suricata (scripts/evaluate_ndpi.py and
scripts/evaluate_suricata.py); the packets here are built from the specifications.
"""

from __future__ import annotations

import base64
import ssl
import struct
from datetime import UTC, datetime, timedelta

import dpkt
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from test_capture import settings

from keynonce_guard.capture.service import CaptureScanService
from keynonce_guard.intel import enrich
from lab.securevault.net import Capture, TcpConnection, TlsChannel, _ip

NOW = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
A, B = "10.9.0.1", "10.9.0.2"


@pytest.fixture(scope="module")
def contexts(tmp_path_factory) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """TLS 1.2 with RSA key transport and a certificate that ended in 2024."""
    folder = tmp_path_factory.mktemp("tls")
    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "mail.example")])
    end = datetime(2024, 1, 1, tzinfo=UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(7)
            .not_valid_before(end - timedelta(days=90)).not_valid_after(end)
            .sign(key, hashes.SHA256()))
    (folder / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder / "k.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(folder / "c.pem", folder / "k.pem")
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.check_hostname, client.verify_mode = False, ssl.CERT_NONE
    for ctx in (client, server):
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers("AES256-GCM-SHA384:@SECLEVEL=0")
    return client, server


def scan(tmp_path, data: bytes, name: str = "a.pcapng"):
    return CaptureScanService(settings(tmp_path), None).scan_uploads([(name, data)])


def reasons(result) -> set[str]:
    return {r for f in result.findings for r in f.evidence["reason_codes"]}


def talk(*parts, port: int, start: datetime = NOW) -> Capture:
    out = Capture(start)
    conn = TcpConnection(out, A, 40101, B, port, 11)
    for side, data in parts:
        conn.send(side, data)
    conn.close()
    return out


def udp(src, sport, dst, dport, payload: bytes) -> bytes:
    body = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
    body.ulen = len(body)
    ip = dpkt.ip.IP(src=_ip(src), dst=_ip(dst), p=17, ttl=64, data=body)
    ip.len = len(ip)
    return bytes(ip)


def raw_pcap(packets: list[bytes], linktype: int = 101) -> bytes:
    head = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    when = int(NOW.timestamp())
    return head + b"".join(struct.pack("<IIII", when, i, len(p), len(p)) + p
                           for i, p in enumerate(packets))


# ------------------------------------------------------------------ reader
def _block(kind: int, body: bytes) -> bytes:
    body += b"\0" * (-len(body) % 4)
    return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)


def test_each_interface_has_its_own_clock_and_link_type(tmp_path, contexts) -> None:
    out = Capture(datetime(2023, 12, 1, tzinfo=UTC))  # the certificate is valid here
    TlsChannel(TcpConnection(out, A, 40101, B, 443, 11), *contexts).close()
    data = _block(0x0A0D0D0A, b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1))
    data += _block(1, struct.pack("<HHI", 101, 0, 0))  # raw IP, microseconds
    data += _block(1, struct.pack("<HHI", 1, 0, 0) + struct.pack("<HHB3x", 9, 1, 9))  # Ethernet, ns
    for index, (ts, frame) in enumerate(out.frames):
        interface = index % 2
        ticks = int(ts * (1e9 if interface else 1e6))
        packet = frame if interface else frame[14:]
        data += _block(6, struct.pack("<IIIII", interface, ticks >> 32, ticks & 0xFFFFFFFF,
                                      len(packet), len(packet)) + packet)
    result = scan(tmp_path, data)
    assert result.stats.tls_sessions == 1 and result.stats.warnings == []
    assert not [r for r in reasons(result) if "CAPTURE_TIME" in r]
    late = scan(tmp_path, data[:-6])
    assert any("bị cắt" in w for w in late.stats.warnings)


@pytest.mark.parametrize("year", [1970, 2026])
def test_certificate_dates_need_a_real_clock(tmp_path, contexts, year) -> None:
    out = Capture(datetime(year, 1, 1, 1, tzinfo=UTC))
    TlsChannel(TcpConnection(out, A, 40101, B, 443, 11), *contexts).close()
    result = scan(tmp_path, out.write())
    assert ("CERT_EXPIRED_AT_CAPTURE_TIME" in reasons(result)) is (year == 2026)
    assert bool(result.stats.warnings) is (year == 1970)


def _wrap(kind: str, frame: bytes) -> tuple[int, bytes]:
    inner = frame[14:]
    if kind == "sll2":
        return 276, b"\x08\x00" + b"\0" * 18 + inner
    if kind == "vxlan":
        return 101, udp("172.16.0.1", 50000, "172.16.0.2", 4789,
                        b"\x08\0\0\0\0\0\x01\0" + frame)
    if kind == "gtp":
        return 101, udp("172.16.0.1", 2152, "172.16.0.2", 2152,
                        b"\x32\xff" + struct.pack(">HII", len(inner) + 4, 1, 0) + inner)
    gre = b"\0\0\x08\0" + inner
    ip = dpkt.ip.IP(src=_ip("172.16.0.1"), dst=_ip("172.16.0.2"), p=47, ttl=64, data=gre)
    ip.len = len(ip)
    return 101, bytes(ip)


ETHER = b"\x02" * 12


def _outer(protocol: int, body: bytes) -> bytes:
    ip = dpkt.ip.IP(src=_ip("172.16.0.1"), dst=_ip("172.16.0.2"), p=protocol, ttl=64, data=body)
    ip.len = len(ip)
    return bytes(ip)


def _layered(kind: str, frame: bytes) -> tuple[int, bytes]:
    inner = frame[14:]
    ppp = b"\0\x21" + inner
    snap = b"\xaa\xaa\x03\0\0\0\x08\0" + inner
    pppoe = b"\x11\0\0\x01" + struct.pack(">H", len(ppp)) + ppp
    v6 = dpkt.ip6.IP6(src=b"\x20" * 16, dst=b"\x21" * 16, nxt=47, hlim=9, plen=len(inner) + 4)

    def over_udp(port: int, body: bytes) -> bytes:
        return udp("172.16.0.1", port, "172.16.0.2", port, body)

    return {
        "vlan": (1, ETHER + b"\x88\xa8\0\x05\x81\0\0\x07\x08\0" + inner),
        "llc": (1, ETHER + struct.pack(">H", len(snap)) + snap),
        "pppoe": (1, ETHER + b"\x88\x64" + pppoe),
        "mpls": (1, ETHER + b"\x88\x47\0\x01\0\x40\0\x02\x01\x40" + inner),
        "pseudowire": (1, ETHER + b"\x88\x47\0\x02\x01\x40\0\0\0\0" + frame),
        "ppp": (9, b"\xff\x03" + ppp),
        "wifi": (105, b"\x08\x01" + b"\0" * 22 + snap),
        "radiotap": (127, b"\0\0\x08\0\0\0\0\0\x88\x01" + b"\0" * 24 + snap),
        "nvgre": (101, _outer(47, b"\x20\0\x65\x58\0\0\x01\0" + frame)),
        "erspan2": (101, _outer(47, b"\x10\0\x88\xbe\0\0\0\x01" + b"\x10" + b"\0" * 7 + frame)),
        "erspan3": (101, _outer(47, b"\x10\0\x22\xeb\0\0\0\x01" + b"\x20" + b"\0" * 11 + frame)),
        "gre6": (101, bytes(v6) + b"\0\0\x08\0" + inner),
        "geneve": (101, over_udp(6081, b"\x01\0\x65\x58\0\0\x01\0" + b"\0" * 4 + frame)),
        "l2tp": (101, over_udp(1701, b"\x40\x02\0\0\0\x01\0\x01" + ppp)),
        "vlan_vxlan_flannel": (1, ETHER + b"\x81\0\0\x07\x08\0"
                               + over_udp(8472, b"\x08\0\0\0\0\0\x01\0" + frame)),
    }[kind]


LAYERS = ["vlan", "llc", "pppoe", "mpls", "pseudowire", "ppp", "wifi", "radiotap", "nvgre",
          "erspan2", "erspan3", "gre6", "geneve", "l2tp", "vlan_vxlan_flannel"]


@pytest.mark.parametrize("kind", ["sll2", "vxlan", "gtp", "gre", *LAYERS])
def test_traffic_inside_tunnels_is_read(tmp_path, kind) -> None:
    wrap = _layered if kind in LAYERS else _wrap
    frames = [wrap(kind, f) for _, f in talk(("c", b"USER bob\r\nPASS Canary-1\r\n"),
                                              port=21).frames]
    result = scan(tmp_path, raw_pcap([p for _, p in frames], frames[0][0]), "a.pcap")
    # VXLAN and Geneve neither encrypt nor authenticate: reading the inner frames is the finding
    overlay = {"OVERLAY_FRAMES_READABLE_ON_UNDERLAY"} if kind in (
        "vxlan", "geneve", "vlan_vxlan_flannel") else set()
    assert reasons(result) == {"FTP_OR_POP3_PASS_COMMAND"} | overlay
    ftp = [f for f in result.findings if f.rule_id != "KN052"]
    assert ftp[0].evidence["endpoints"] == [f"{B}:21<ftp>"]


@pytest.mark.parametrize("kind", LAYERS)
def test_damaged_layers_do_not_stop_the_scan(tmp_path, kind) -> None:
    good = talk(("c", b"USER bob\r\nPASS Canary-1\r\n"), port=21).frames
    link, packet = _layered(kind, good[3][1])
    cut = [packet[:n] for n in range(min(len(packet), 90))]
    noise = [packet[:n] + b"\xff\xff" + packet[n + 2 :] for n in range(80)]
    assert scan(tmp_path, raw_pcap([*cut, *noise], link), "a.pcap").stats.packets > 100


def test_traffic_on_a_tunnel_port_that_is_no_tunnel_is_kept(tmp_path) -> None:
    body = bytes([2, 1, 1]) + b"\x04\x06Canary" + b"\xa0\x02\x30\x00"
    packet = udp(A, 2152, B, 161, b"\x30" + bytes([len(body)]) + body)
    assert reasons(scan(tmp_path, raw_pcap([packet]), "a.pcap")) == {"SNMP_COMMUNITY_WITHOUT_ANSWER"}


@pytest.mark.parametrize("order", [(0, 1, 2), (2, 0, 1)])
def test_fragments_are_joined(tmp_path, order) -> None:
    packet = udp(B, 88, A, 50000, _reply(23, 18))
    body, parts = packet[20:], []
    for at in range(0, len(body), 64):
        more = 0x2000 if at + 64 < len(body) else 0
        piece = body[at : at + 64]
        parts.append(packet[:2] + struct.pack(">HHH", 20 + len(piece), 77, more | at // 8)
                     + packet[8:20] + piece)
    assert len(parts) >= 3
    arranged = [parts[i] for i in order] + parts[3:]
    assert reasons(scan(tmp_path, raw_pcap(arranged), "a.pcap")) == {
        "KERBEROS_TICKET_ENCRYPTED_WITH_RC4"}
    assert scan(tmp_path, raw_pcap(arranged[:1] + arranged[2:]), "a.pcap").findings == []


def test_second_connection_on_the_same_ports_is_kept_apart(tmp_path) -> None:
    out = Capture(NOW)
    for isn, user in ((900_000, b"one"), (11, b"two")):
        conn = TcpConnection(out, A, 40101, B, 21, isn)
        conn.send("c", b"USER " + user + b"\r\nPASS Canary-" + user + b"\r\n")
        conn.close()
    result = scan(tmp_path, out.write())
    assert result.stats.tcp_connections == 2 and result.stats.stream_gaps == 0
    assert result.findings[0].evidence["occurrence_count"] == 2


# ------------------------------------------------------------------ TLS
@pytest.mark.parametrize(("port", "before"), [
    (25, (("s", b"220 mx\r\n"), ("c", b"EHLO a\r\nSTARTTLS\r\n"), ("s", b"220 go\r\n"))),
    (143, (("s", b"* OK\r\n"), ("c", b"a1 STARTTLS\r\n"), ("s", b"a1 OK\r\n"))),
    (5432, (("c", b"\0\0\0\x08\x04\xd2\x16\x2f"), ("s", b"S"))),
    (3128, (("c", b"CONNECT x:443 HTTP/1.1\r\nHost: x\r\n\r\n"), ("s", b"HTTP/1.1 200 OK\r\n\r\n"))),
])
def test_tls_after_an_upgrade_is_read(tmp_path, contexts, port, before) -> None:
    out = Capture(NOW)
    conn = TcpConnection(out, A, 40101, B, port, 11)
    for side, data in before:
        conn.send(side, data)
    TlsChannel(conn, *contexts).close()
    result = scan(tmp_path, out.write())
    assert result.stats.tls_sessions == 1
    assert {"NO_FORWARD_SECRECY_RSA_KEY_TRANSPORT", "CERT_EXPIRED_AT_CAPTURE_TIME"} <= reasons(
        result)


@pytest.mark.parametrize(("hmac", "over_tcp", "crypt"), [
    (0, False, False), (20, False, False), (0, True, False), (0, False, True)])
def test_tls_inside_openvpn(tmp_path, contexts, hmac, over_tcp, crypt) -> None:
    plain = Capture(NOW)
    TlsChannel(TcpConnection(plain, A, 40101, B, 443, 11), *contexts)
    out, numbers = Capture(NOW), {}
    vpn = TcpConnection(out, A, 40102, B, 1194, 5) if over_tcp else None
    if vpn:
        vpn.send("c", b"\0\x0e\x38" + b"C" * 8 + b"\0" * 5)
        vpn.send("s", b"\0\x0e\x40" + b"S" * 8 + b"\0" * 5)
    packets = []
    for _, frame in plain.frames:
        ip = dpkt.ip.IP(frame[14:])
        side = "c" if ip.data.dport == 443 else "s"
        if not ip.data.data:
            continue
        numbers[side] = numbers.get(side, 0) + 1
        data = bytes(b ^ 0x5A for b in ip.data.data) if crypt else ip.data.data
        packet = (b"\x20" + (b"C" if side == "c" else b"S") * 8 + b"h" * hmac
                  + (b"\0" * 8 if hmac else b"") + b"\x01\0\0\0\0" + b"R" * 8
                  + struct.pack(">I", numbers[side]) + data)
        if vpn:
            vpn.send(side, struct.pack(">H", len(packet)) + packet)
        else:
            packets.append(udp(A, 5000, B, 1194, packet) if side == "c"
                           else udp(B, 1194, A, 5000, packet))
    result = scan(tmp_path, out.write() if vpn else raw_pcap(packets))
    expected = {"NO_FORWARD_SECRECY_RSA_KEY_TRANSPORT", "CERT_EXPIRED_AT_CAPTURE_TIME"}
    assert expected <= reasons(result) if not crypt else result.findings == []


def test_password_before_starttls_is_still_cleartext(tmp_path, contexts) -> None:
    out = Capture(NOW)
    conn = TcpConnection(out, A, 40101, B, 25, 11)
    conn.send("c", b"AUTH PLAIN AGJvYgBDYW5hcnk=\r\nSTARTTLS\r\n")
    conn.send("s", b"220 go\r\n")
    TlsChannel(conn, *contexts).close()
    assert "SASL_PLAIN_CLEARTEXT" in reasons(scan(tmp_path, out.write()))


def _v2_hello(version: bytes) -> bytes:
    body = b"\x01" + version + b"\0\x06\0\0\0\x10" + b"\0\0\x35\0\0\x05" + b"r" * 16
    return bytes([0x80, len(body)]) + body


SERVER_HELLO = (b"\x16\x03\x01\0\x2a\x02\0\0\x26\x03\x01" + b"s" * 32 + b"\0\0\x05\0")
SSL2_SERVER = b"\x80\x1e\x04\0\x01\0\x02\0\0\0\x03\0\x10" + b"\x01\0\x80" + b"i" * 16


@pytest.mark.parametrize(("sent", "received", "expected"), [
    (_v2_hello(b"\x03\x01"), SERVER_HELLO, {"TLS_VERSION_BELOW_1_2", "WEAK_CIPHER_RC4"}),
    (_v2_hello(b"\0\x02"), SSL2_SERVER, {"SSLV2_VERSION_BELOW_1_2"}),
    (_v2_hello(b"\x03\x01"), b"", {"CLIENT_SUPPORTS_ONLY_VERSIONS_BELOW_1_2"}),
    (b"\x80\x1c\x01 not a hello of any kind", b"", set()),
])
def test_sslv2_format_hello(tmp_path, sent, received, expected) -> None:
    parts = [("c", sent)] + ([("s", received)] if received else [])
    found = reasons(scan(tmp_path, talk(*parts, port=443).write()))
    assert expected <= found and bool(expected) == bool(found)


# ------------------------------------------------------------------ passwords
def _login7(password: str) -> bytes:
    secret = bytes(((b << 4 | b >> 4) & 0xFF) ^ 0xA5 for b in password.encode("utf-16-le"))
    body = bytearray(94)
    body[4:8] = b"\x04\0\0\x74"
    body[44:48] = struct.pack("<HH", 94, len(password))
    body = bytes(body) + secret
    return b"\x10\x01" + struct.pack(">H", len(body) + 8) + b"\0\0\x01\0" + body


def _mqtt(flags: int, payload: bytes) -> bytes:
    body = b"\0\x04MQTT\x04" + bytes([flags]) + b"\0\x3c" + payload
    return b"\x10" + bytes([len(body)]) + body


@pytest.mark.parametrize(("port", "sent", "expected"), [
    (25, b"AUTH LOGIN\r\nYm9i\r\nQ2FuYXJ5\r\n", "SASL_PASSWORD_CLEARTEXT"),
    (25, b"AUTH LOGIN Ym9i\r\nQ2FuYXJ5\r\n", "SASL_PASSWORD_CLEARTEXT"),
    (143, b"a AUTHENTICATE PLAIN\r\nAGJvYgBDYW5hcnk=\r\n", "SASL_PASSWORD_CLEARTEXT"),
    (143, b"a AUTHENTICATE PLAIN AGJvYgBDYW5hcnk=\r\n", "SASL_PLAIN_CLEARTEXT"),
    (119, b"AUTHINFO USER bob\r\nAUTHINFO PASS Canary\r\n", "NNTP_PASSWORD_CLEARTEXT"),
    (6667, b"PRIVMSG NickServ :IDENTIFY Canary\r\n", "IRC_PASSWORD_CLEARTEXT"),
    (5222, b"<auth xmlns='x' mechanism='PLAIN'>AGJvYgBDYW5hcnk=</auth>",
     "XMPP_SASL_PLAIN_CLEARTEXT"),
    (1433, _login7("Canary-1"), "MSSQL_LOGIN7_PASSWORD_CLEARTEXT"),
    (1883, _mqtt(0xC2, b"\0\x01c\0\x03bob\0\x06Canary"), "MQTT_CONNECT_PASSWORD_CLEARTEXT"),
    # a flag without the field, a cancelled login and an anonymous login hold no secret
    (1883, _mqtt(0x42, b"\0\x01c"), None),
    (143, b'a1 LOGIN "bob smith" "Can ary"\r\n', "IMAP_LOGIN_CLEARTEXT"),
    (143, b"a1 LOGIN {3}\r\nbob {6}\r\nCanary\r\n", "IMAP_LOGIN_CLEARTEXT"),
    (1225, b"Anonymous login succeeded for bob\r\n", None),  # an FTP client inside a shell
    (1225, b"230 login accepted for bob, welcome\r\n", None),
    (25, b"AUTH LOGIN\r\n*\r\nQUIT\r\n", None),
    (21, b"USER anonymous\r\nPASS me@example.org\r\n", None),
    (1433, _login7(""), None),
])
def test_password_forms(tmp_path, port, sent, expected) -> None:
    result = scan(tmp_path, talk(("c", sent), port=port).write())
    assert reasons(result) == ({expected} if expected else set())
    assert b"Canary" not in str([f.model_dump() for f in result.findings]).encode()


@pytest.mark.parametrize(("choice", "login", "found"), [
    (2, b"\x01\x03bob\x06Canary", True), (0, b"\x01\x03bob\x06Canary", False),
    (2, b"\x01\x03bob\x09Canary", False)])
def test_socks5_password(tmp_path, choice, login, found) -> None:
    out = talk(("c", b"\x05\x02\0\x02"), ("s", bytes([5, choice])), ("c", login), port=1080)
    assert (reasons(scan(tmp_path, out.write())) == {"SOCKS5_PASSWORD_CLEARTEXT"}) is found


@pytest.mark.parametrize(("version", "found"), [(0, True), (1, True), (3, False)])
def test_snmp_community(tmp_path, version, found) -> None:
    body = bytes([2, 1, version]) + b"\x04\x06Canary" + b"\xa0\x02\x30\x00"
    packet = udp(A, 50000, B, 161, b"\x30" + bytes([len(body)]) + body)
    result = scan(tmp_path, raw_pcap([packet]), "a.pcap")
    assert reasons(result) == ({"SNMP_COMMUNITY_WITHOUT_ANSWER"} if found else set())


# ------------------------------------------------------------------ IKE
def _ike(version: int, exchange: int, flags: int, answer: bool, kind: int, sa: bytes) -> bytes:
    payload = b"\0\0" + struct.pack(">H", len(sa) + 4) + sa
    return (b"i" * 8 + (b"r" if answer else b"\0") * 8 + bytes([kind, version << 4, exchange, flags])
            + b"\0" * 4 + struct.pack(">I", 28 + len(payload)) + payload)


def _v1(cipher: int, digest: int, auth: int, group: int) -> bytes:
    values = b"".join(struct.pack(">HH", 0x8000 | k, v)
                      for k, v in ((1, cipher), (2, digest), (3, auth), (4, group)))
    transform = b"\0\0" + struct.pack(">H", 8 + len(values)) + b"\x01\x01\0\0" + values
    proposal = b"\0\0" + struct.pack(">H", 8 + len(transform)) + b"\x01\x01\0\x01" + transform
    return struct.pack(">II", 1, 1) + proposal


def _v2(*transforms: tuple[int, int]) -> bytes:
    body = b"".join(bytes([0 if i == len(transforms) - 1 else 3, 0]) + struct.pack(">H", 8)
                    + bytes([kind, 0]) + struct.pack(">H", number)
                    for i, (kind, number) in enumerate(transforms))
    return b"\0\0" + struct.pack(">H", 8 + len(body)) + bytes([1, 1, 0, len(transforms)]) + body


STRONG = _v2((1, 20), (2, 5), (4, 19))
WEAK = _v2((1, 3), (2, 1), (3, 1), (4, 2))


def _ike_scan(tmp_path, *messages: tuple[bool, bytes], port: int = 500):
    return scan(tmp_path, raw_pcap([
        udp(B, port, A, 500, m) if answer else udp(A, 500, B, port, m)
        for answer, m in messages]), "a.pcap")


def test_ikev2_answer_decides_and_an_offer_is_only_a_hint(tmp_path) -> None:
    offer = (False, _ike(2, 34, 0x08, False, 33, WEAK))
    expected = {"IKE_CIPHER_3DES", "IKE_PRF_MD5", "IKE_INTEGRITY_MD5_OR_DES",
                "IKE_DH_BELOW_2048_GROUP_2"}
    result = _ike_scan(tmp_path, offer, (True, _ike(2, 34, 0x20, True, 33, WEAK)))
    assert reasons(result) == expected
    assert {(f.rule_id, f.status, f.evidence["server"]) for f in result.findings} == {
        ("KN038", "dynamic_confirmed", f"{B}:500")}
    assert _ike_scan(tmp_path, offer, (True, _ike(2, 34, 0x20, True, 33, STRONG))).findings == []
    alone = _ike_scan(tmp_path, offer)
    assert reasons(alone) == expected and {f.status for f in alone.findings} == {"needs_review"}
    # behind NAT the message moves to port 4500 with four zero bytes in front
    nat = _ike_scan(tmp_path, (True, b"\0" * 4 + _ike(2, 34, 0x20, True, 33, WEAK)), port=4500)
    assert reasons(nat) == expected


def test_ikev1_aggressive_mode_with_a_shared_key(tmp_path) -> None:
    result = _ike_scan(tmp_path, (True, _ike(1, 4, 0, True, 1, _v1(5, 1, 1, 2))))
    assert reasons(result) == {
        "IKEV1_DEPRECATED_RFC9395", "IKE_CIPHER_3DES", "IKE_HASH_MD5",
        "IKE_DH_BELOW_2048_GROUP_2", "IKEV1_AGGRESSIVE_MODE_PSK_HASH_EXPOSED"}
    main = _ike_scan(tmp_path, (True, _ike(1, 2, 0, True, 1, _v1(7, 4, 1, 14))))
    assert reasons(main) == {"IKEV1_DEPRECATED_RFC9395"}


def test_ikev1_seen_from_the_middle(tmp_path) -> None:
    later = b"i" * 8 + b"r" * 8 + bytes([5, 0x10, 2, 1]) + b"\0" * 4 + struct.pack(">I", 60)
    found = _ike_scan(tmp_path, (False, later + b"e" * 32)).findings
    assert [(f.rule_id, f.status) for f in found] == [("KN038", "needs_review")]
    assert _ike_scan(tmp_path, (False, later + b"e" * 30)).findings == []


@pytest.mark.parametrize("cut", range(0, 76, 5))
def test_damaged_ike_messages_do_not_crash(tmp_path, cut) -> None:
    message = _ike(2, 34, 0x20, True, 33, WEAK)
    damaged = message[:cut] + b"\xff" * 4 + message[cut + 4 :]
    _ike_scan(tmp_path, (True, damaged), (True, message[:cut]))


# ------------------------------------------------------------------ Kerberos
def der(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    size = bytes([len(body)]) if len(body) < 128 else b"\x82" + struct.pack(">H", len(body))
    return bytes([tag]) + size + body


def _reply(ticket: int, enc: int, to_service: bool = False) -> bytes:
    def number(tag, value):
        return der(0xA0 + tag, der(2, bytes([value])))

    def text(value):
        return der(0x1B, value)

    def sealed(etype):
        return der(0x30, number(0, etype), der(0xA2, der(4, b"x" * 40)))

    name = der(0x30, number(0, 2), der(0xA1, der(0x30, text(b"http"), text(b"web.example"))))
    body = der(0x61, der(0x30, number(0, 5), der(0xA1, text(b"EXAMPLE")), der(0xA2, name),
                         der(0xA3, sealed(ticket))))
    if to_service:
        return der(0x6E, der(0x30, number(0, 5), number(1, 14), der(0xA2, der(3, b"\0" * 5)),
                             der(0xA3, body), der(0xA4, sealed(enc)), der(0xA5, b"\x05\0" * 80)))
    return der(0x6D, der(0x30, number(0, 5), number(1, 13), der(0xA3, text(b"EXAMPLE")),
                         der(0xA4, name), der(0xA5, body), der(0xA6, sealed(enc))))


@pytest.mark.parametrize(("ticket", "reply", "expected"), [
    (23, 18, {"KERBEROS_TICKET_ENCRYPTED_WITH_RC4"}),
    (18, 3, {"KERBEROS_REPLY_ENCRYPTED_WITH_DES"}),
    (18, 18, set()),
])
def test_kerberos_encryption_types_over_udp_and_tcp(tmp_path, ticket, reply, expected) -> None:
    message = _reply(ticket, reply)
    over_udp = scan(tmp_path, raw_pcap([udp(B, 88, A, 50000, message)]), "a.pcap")
    framed = struct.pack(">I", len(message)) + message
    over_tcp = scan(tmp_path, talk(("c", b"\0\0\0\x01x"), ("s", framed + framed), port=88).write())
    assert reasons(over_udp) == reasons(over_tcp) == expected
    if expected:
        assert over_tcp.findings[0].evidence["occurrences"][0]["service"] == "http/web.example"
    scan(tmp_path, raw_pcap([udp(B, 88, A, 50000, message[:n]) for n in range(0, 200, 7)]),
         "a.pcap")


@pytest.mark.parametrize("etype", [23, 18])
def test_ticket_shown_to_a_service(tmp_path, etype) -> None:
    ticket = _reply(etype, 18, to_service=True)
    smb = talk(("c", b"\0\0\x02\0\xfeSMB" + b"\0" * 60 + ticket), port=445)
    http = talk(("c", b"GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Negotiate "
                 + base64.b64encode(ticket) + b"\r\n\r\n"), port=80)
    for capture in (smb, http):
        result = scan(tmp_path, capture.write())
        weak = [f for f in result.findings if f.rule_id == "KN038"]
        assert bool(weak) is (etype == 23)
        if weak:
            assert reasons(result) >= {"KERBEROS_TICKET_ENCRYPTED_WITH_RC4"}


def test_kerberoasting_is_linked_to_kerberos_findings_only(tmp_path) -> None:
    ticket = scan(tmp_path, raw_pcap([udp(B, 88, A, 50000, _reply(23, 18))]), "a.pcap")
    tunnel = _ike_scan(tmp_path, (True, _ike(2, 34, 0x20, True, 33, WEAK)))
    linked = [{t["id"] for t in enrich(r.findings[0])["attack_techniques"]}
              for r in (ticket, tunnel)]
    assert linked == [{"T1040", "T1558.003"}, {"T1040"}]


def test_digest_is_a_hash_for_review_and_not_a_leaked_password(tmp_path) -> None:
    line = b'GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username="u", response="0a1b"\r\n\r\n'
    found = scan(tmp_path, talk(("c", line), port=80).write()).findings
    assert [(f.rule_id, f.status) for f in found] == [("KN018", "needs_review")]


def _one_way(capture: Capture, side: str, keep_syn: bool) -> bytes:
    """What a mirror port of one direction writes, or a capture that began too late."""
    source = _ip(A if side == "c" else B)
    frames = [f[14:] for _, f in capture.frames if (side == "both" or f[26:30] == source)
              and (keep_syn or not dpkt.ip.IP(f[14:]).data.flags & 2)]
    return raw_pcap(frames)


@pytest.mark.parametrize(("side", "keep_syn"), [("s", True), ("s", False), ("both", False)])
@pytest.mark.parametrize("port", [443, 50443])
def test_server_side_alone_is_enough_for_tls(tmp_path, contexts, side, keep_syn, port) -> None:
    out = Capture(NOW)
    TlsChannel(TcpConnection(out, A, 40101, B, port, 11), *contexts).close()
    result = scan(tmp_path, _one_way(out, side, keep_syn), "a.pcap")
    assert {"NO_FORWARD_SECRECY_RSA_KEY_TRANSPORT", "CERT_EXPIRED_AT_CAPTURE_TIME"} <= reasons(
        result)
    assert {f.evidence["server"] for f in result.findings if f.rule_id == "KN010"} <= {
        f"{B}:{port}"}


@pytest.mark.parametrize("side", ["c", "both"])
def test_password_on_a_high_port_without_the_tcp_handshake(tmp_path, side) -> None:
    out = talk(("s", b"220 ready\r\n"), ("c", b"USER bob\r\nPASS Canary-1\r\n"), port=50021)
    result = scan(tmp_path, _one_way(out, side, False), "a.pcap")
    assert reasons(result) == {"FTP_OR_POP3_PASS_COMMAND"}
    assert result.findings[0].evidence["endpoints"][0].startswith(f"{B}:50021")


@pytest.mark.parametrize("header", [b"", b"\x01\x00\x00\x00"], ids=["plain", "capwap"])
@pytest.mark.parametrize("server_only", [False, True])
def test_dtls_in_capwap_and_from_the_server_side_only(tmp_path, header, server_only) -> None:
    packets = []
    with open("corpus/pcap/public/wireshark-unseen/snakeoil-dtls.pcap", "rb") as handle:
        for _, frame in dpkt.pcap.Reader(handle):
            ip = dpkt.ethernet.Ethernet(frame).data
            if server_only and ip.data.sport != 4433:
                continue
            packets.append(udp(A if ip.data.dport == 4433 else B, ip.data.sport,
                               B if ip.data.dport == 4433 else A, ip.data.dport,
                               header + bytes(ip.data.data)))
    result = scan(tmp_path, raw_pcap(packets), "a.pcap")
    found = [f for f in result.findings if "DTLS_VERSION_BELOW_1_2" in f.evidence["reason_codes"]]
    assert [f.evidence["server"] for f in found] == [f"{B}:4433"]


def test_the_end_that_opens_tcp_may_be_the_tls_server(tmp_path, contexts) -> None:
    out = Capture(NOW)
    TlsChannel(TcpConnection(out, A, 40101, B, 443, 11), *contexts).close()
    frames = []
    for _, frame in out.frames:  # give each SYN to the other side
        ip = dpkt.ip.IP(frame[14:])
        if ip.data.flags & 2:
            ip.data.flags ^= dpkt.tcp.TH_ACK
        frames.append(bytes(ip))
    result = scan(tmp_path, raw_pcap(frames), "a.pcap")
    assert "NO_FORWARD_SECRECY_RSA_KEY_TRANSPORT" in reasons(result)
    assert {f.evidence["server"] for f in result.findings if f.rule_id == "KN010"} == {f"{B}:443"}


def _rdp(number: int, piece: bytes, extra: bool, kind: int = 0) -> bytes:
    """A data packet of [MS-RDPEUDP2] 2.2.1, with every optional block when asked."""
    flags = 0x004 | (0x159 if extra else 0)
    body = struct.pack("<H", 0xC000 | flags)
    if extra:
        body += b"\x64\0\x03\x01\0\x01\x02\xaa\xbb" + b"\x0a" + b"\x01\xf4\x01" + b"\x64\0"
    body += struct.pack("<H", 100 + number)
    if extra:
        body += b"\x01\0\x82" + b"ttt" + b"vv"
    packet = bytes([0xE0 | kind << 1]) + body + struct.pack("<H", number) + piece
    return packet[7:8] + packet[1:7] + packet[:1] + packet[8:]


@pytest.mark.parametrize("extra", [False, True])
@pytest.mark.parametrize("kind", [0, 8], ids=["data", "dummy"])
def test_tls_inside_rdp_over_udp(tmp_path, contexts, extra, kind) -> None:
    plain, numbers, packets = Capture(NOW), {"c": 0, "s": 0}, []
    TlsChannel(TcpConnection(plain, A, 40101, B, 443, 11), *contexts)
    for _, frame in plain.frames:
        ip = dpkt.ip.IP(frame[14:])
        side = "c" if ip.data.dport == 443 else "s"
        if ip.data.data:
            numbers[side] += 1
            packet = _rdp(numbers[side], ip.data.data, extra, kind)
            packets.append(udp(A, 5000, B, 3389, packet) if side == "c"
                           else udp(B, 3389, A, 5000, packet))
    result = scan(tmp_path, raw_pcap(packets), "a.pcap")
    if kind:
        assert result.findings == []
        return
    assert {"NO_FORWARD_SECRECY_RSA_KEY_TRANSPORT", "CERT_EXPIRED_AT_CAPTURE_TIME"} <= reasons(
        result)
    assert {f.evidence["server"] for f in result.findings if f.rule_id == "KN010"} == {f"{B}:3389"}


@pytest.mark.parametrize(("name", "accepted"), [
    ("2016-11-07-09:53.pcap", True), ("C:a.pcap", False), ("c:/a.pcap", False),
    ("../a.pcap", False), ("//host/a.pcap", False)])
def test_a_time_in_the_file_name_is_no_drive_letter(tmp_path, name, accepted) -> None:
    from keynonce_guard.ingest import UploadRejected
    data = raw_pcap([udp(A, 5000, B, 53, b"x")])
    if accepted:
        assert scan(tmp_path, data, name).stats.packets == 1
    else:
        with pytest.raises(UploadRejected):
            scan(tmp_path, data, name)


def snmp(kind: int, community: bytes = b"Canary", tail: bytes = b"") -> bytes:
    request = (b"\x06\x03\x2b\x06\x01" if kind == 0xA4 else b"\2\1\7\2\1\0\2\1\0\x30\0") + tail
    body = b"\2\1\1\4" + bytes([len(community)]) + community + bytes([kind, len(request)]) + request
    return b"\x30" + bytes([len(body)]) + body


@pytest.mark.parametrize(("payload", "server"), [
    (snmp(0xA0), f"{B}:8161"), (snmp(0xA2), f"{A}:50000"), (snmp(0xA4), f"{B}:8161"),
    (snmp(0xA0, b"\x80\x81"), None), (snmp(0xA0, tail=b"\0"), None), (snmp(0xA0) + b"\0", None)])
def test_snmp_on_another_port(tmp_path, payload, server) -> None:
    result = scan(tmp_path, raw_pcap([udp(A, 50000, B, 8161, payload)]), "a.pcap")
    assert [f.evidence["endpoints"][0] for f in result.findings] == (
        [f"{server}<snmp>"] if server else [])


def test_snmp_straight_on_ethernet(tmp_path) -> None:
    frame = b"\2\0\0\0\0\2\2\0\0\0\0\1\x81\x4c" + snmp(0xA0).ljust(46, b"\0")
    result = scan(tmp_path, raw_pcap([frame], 1), "a.pcap")
    assert reasons(result) == {"SNMP_COMMUNITY_CLEARTEXT"}


def test_wifi_dpp_connector_is_not_a_secret(tmp_path) -> None:
    connector = base64.b64encode(b'{"typ":"dppCon","kid":"k","alg":"ES256"}').rstrip(b"=") + b".e30.c2ln"
    out = talk(("c", b"config " + connector), ("s", b"ok"), port=7871)
    assert reasons(scan(tmp_path, out.write())) == set()
