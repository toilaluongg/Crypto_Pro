"""Old logon, routing and link protocols (KN039 and the password forms of KN018).

Each weak message has a twin that must stay silent. The bytes follow the specification of each
protocol; the gaps were found with scripts/evaluate_blackbox.py on captures of other people.
"""

from __future__ import annotations

import base64
import struct

import dpkt
import pytest
from test_foreign_captures import A, B, raw_pcap, reasons, scan, talk, udp

from keynonce_guard.evidence import Fingerprinter
from lab.securevault.net import _ip


def tcp(tmp_path, port: int, *parts) -> set[str]:
    return reasons(scan(tmp_path, talk(*parts, port=port).write()))


def ip(tmp_path, *packets: bytes, linktype: int = 101) -> set[str]:
    return reasons(scan(tmp_path, raw_pcap(list(packets), linktype), "a.pcap"))


def ntlm(size: int) -> bytes:
    head = b"NTLMSSP\0" + struct.pack("<I", 3)
    fields = struct.pack("<HHI", 24, 24, 88) + struct.pack("<HHI", size, size, 112)
    return head + (fields + bytes(60)).ljust(76, b"\0") + b"L" * 24 + b"N" * size


@pytest.mark.parametrize(("size", "expected"), [
    (24, {"NTLMV1_RESPONSE_DES"}), (180, {"NTLMV2_RESPONSE_OPEN_TO_GUESSING"}), (0, set())])
def test_ntlm_generation(tmp_path, size, expected) -> None:
    assert tcp(tmp_path, 445, ("c", b"\0\0\1\0\xfeSMB" + ntlm(size)), ("s", b"ok")) == expected
    http = b"GET / HTTP/1.1\r\nHost: x\r\nAuthorization: NTLM " + base64.b64encode(ntlm(size))
    found = tcp(tmp_path, 80, ("c", http + b"\r\n\r\n"), ("s", b"HTTP/1.1 200 OK\r\n\r\n"))
    assert {r for r in found if r.startswith("NTLM")} == expected


def smb1(ansi: bytes, wide: bytes) -> bytes:
    words = struct.pack("<4xHHHIHHII", 4356, 10, 0, 0, len(ansi), len(wide), 0, 0)
    return b"\xffSMB\x73" + bytes(27) + b"\x0d" + words + struct.pack("<H", 50) + ansi + wide


@pytest.mark.parametrize(("mode", "ansi", "wide", "expected"), [
    (3, b"L" * 24, b"N" * 24, {"NTLMV1_RESPONSE_DES"}),
    (3, b"L" * 24, b"", {"LM_RESPONSE_DES"}),
    (1, b"hunter2\0", b"", {"SMB1_PASSWORD_CLEARTEXT"}),
    (3, b"\0", b"", set()),  # anonymous
])
def test_smb1_session_setup(tmp_path, mode, ansi, wide, expected) -> None:
    answer = b"\0\0\0\x60\xffSMB\x72" + bytes(27) + b"\x11\0\0" + bytes([mode]) + bytes(60)
    assert tcp(tmp_path, 139, ("c", b"\0\0\0\x20\xffSMB\x72" + bytes(27)), ("s", answer),
               ("c", b"\0\0\0\x80" + smb1(ansi, wide))) == expected


@pytest.mark.parametrize(("choice", "expected"), [
    (1, {"VNC_WITHOUT_AUTHENTICATION_OR_ENCRYPTION"}),
    (2, {"VNC_AUTHENTICATION_DES_8_CHARACTERS"}), (19, set())])  # 19: VeNCrypt, TLS
def test_vnc(tmp_path, choice, expected) -> None:
    assert tcp(tmp_path, 5900, ("s", b"RFB 003.008\n"), ("c", b"RFB 003.008\n"),
               ("s", bytes([1, choice])), ("c", bytes([choice])), ("s", b"r" * 16)) == expected


@pytest.mark.parametrize(("method", "expected"), [
    (2, {"RDP_STANDARD_SECURITY_RC4_128"}), (16, {"RDP_STANDARD_SECURITY_3DES"}), (0, set())])
def test_rdp(tmp_path, method, expected) -> None:
    security = b"\x02\x0c" + struct.pack("<HII", 12, method, 2 if method else 0)
    assert tcp(tmp_path, 3389, ("c", b"\x03\0\0\x0b\x06\xe0\0\0\0\0\0"),
               ("s", b"\x03\0\0\x0b\x06\xd0\0\0\0\0\0"), ("c", b"\x03\0\0\x08hhhh"),
               ("s", b"\x03\0\0\x40" + bytes(20) + security + bytes(20))) == expected


def test_database_logons(tmp_path) -> None:
    md5 = [("c", b"\0\0\0\x08\0\3\0\0"), ("s", b"R\0\0\0\x0c\0\0\0\x05salt"),
           ("c", b"p\0\0\0\x28md5" + b"a" * 32 + b"\0")]
    assert tcp(tmp_path, 5432, *md5) == {"POSTGRES_MD5_RESPONSE_OPEN_TO_GUESSING"}
    scram = [md5[0], ("s", b"R\0\0\0\x17\0\0\0\x0aSCRAM-SHA-256\0\0"), ("c", b"p\0\0\0\x20n,,n=")]
    assert tcp(tmp_path, 5432, *scram) == set()

    def mysql(plugin: bytes, size: int) -> set[str]:
        body = struct.pack("<IIB23x", 0x0200, 1 << 24, 33) + b"root\0" + bytes([size]) + b"h" * size
        login = body + plugin + b"\0"
        return tcp(tmp_path, 3306, ("s", b"\x4a\0\0\0\x0a8.0.1\0" + bytes(60)),
                   ("c", len(login).to_bytes(3, "little") + b"\1" + login))

    assert mysql(b"mysql_native_password", 20) == {"MYSQL_NATIVE_SHA1_RESPONSE_OPEN_TO_GUESSING"}
    assert mysql(b"caching_sha2_password", 32) == set()


def test_plain_logons_of_amqp_and_cassandra(tmp_path) -> None:
    login = b"\0guest\0s3cret"
    size = len(login).to_bytes(4, "big")
    assert tcp(tmp_path, 5672, ("c", b"AMQP\0\0\x09\1"), ("s", b"\1\0\0start"),
               ("c", b"\1\0\0\0\0\0\x40\0\x0a\0\x0b\0\0\0\0\x05PLAIN" + size + login)
               ) == {"AMQP_SASL_PLAIN_CLEARTEXT"}
    frame = b"\4\0\0\1\x0f" + (len(login) + 4).to_bytes(4, "big") + size + login
    assert tcp(tmp_path, 9042, ("c", b"\4\0\0\0\1\0\0\0\0"), ("s", b"\x84"), ("c", frame)
               ) == {"CASSANDRA_SASL_PLAIN_CLEARTEXT"}


def test_tacacs(tmp_path) -> None:
    def packet(flags: int) -> bytes:
        return b"\xc0\1\1" + bytes([flags]) + b"\0\0\0\7\0\0\0\x10" + b"x" * 16

    assert tcp(tmp_path, 49, ("c", packet(0)), ("s", b"k")) == {"TACACS_MD5_OBFUSCATION_RFC8907"}
    assert tcp(tmp_path, 49, ("c", packet(1)), ("s", b"k")) == {"TACACS_UNENCRYPTED_FLAG_CLEARTEXT"}
    assert tcp(tmp_path, 49, ("c", packet(1) + packet(0)), ("s", b"k")) == {
        "TACACS_UNENCRYPTED_FLAG_CLEARTEXT", "TACACS_MD5_OBFUSCATION_RFC8907"}
    assert tcp(tmp_path, 4949, ("c", packet(0)), ("s", b"k")) == set()


def test_r_commands(tmp_path) -> None:
    trusted = {"R_COMMAND_TRUSTS_ADDRESS_WITHOUT_ENCRYPTION"}
    assert tcp(tmp_path, 514, ("c", b"1022\0root\0root\0id\0"), ("s", b"\0")) == trusted
    assert tcp(tmp_path, 513, ("c", b"\0bob\0bob\0xterm/38400\0"), ("s", b"\0")) == trusted
    assert tcp(tmp_path, 512, ("c", b"0\0bob\0hunter2\0id\0"), ("s", b"\0")
               ) == {"REXEC_PASSWORD_CLEARTEXT"}
    assert tcp(tmp_path, 514, ("c", b"<13>Dec 1 host app: hello\n"), ("s", b"")) == set()  # syslog


def radius(*attributes: tuple[int, bytes]) -> bytes:
    body = b"".join(bytes([k, len(v) + 2]) + v for k, v in attributes)
    return b"\1\7" + (20 + len(body)).to_bytes(2, "big") + b"R" * 16 + body


@pytest.mark.parametrize(("port", "payload", "expected"), [
    (1812, radius((1, b"bob"), (2, b"x" * 16)),
     {"RADIUS_WITHOUT_MESSAGE_AUTHENTICATOR_CVE_2024_3596"}),
    (1812, radius((1, b"bob"), (2, b"x" * 16), (80, b"m" * 16)), set()),
    (1985, b"\0\0\x10\3\x0a\x78\1\0cisco\0\0\0" + bytes(4), {"HSRP_DEFAULT_PASSWORD_CISCO"}),
    (1985, b"\0\0\x10\3\x0a\x78\1\0s3cret\0\0" + bytes(4), {"HSRP_PASSWORD_CLEARTEXT"}),
    (1985, b"\0\0\x10\3\x0a\x78\1\0" + bytes(12) + b"\4\x1c" + bytes(28),
     {"ROUTING_KEYED_MD5_RFC6151"}),
    (1985, b"\0\3\0\x0a\1" + bytes(15), set()),  # advertisement: no text field
    (520, b"\2\2\0\0\xff\xff\0\2s3cret" + bytes(10) + bytes(20), {"RIP_PASSWORD_CLEARTEXT"}),
    (520, b"\2\2\0\0\0\2\0\0" + bytes(16), set()),
    (3784, b"\x20\x44\3\x21" + bytes(20) + b"\1\x09\1s3cret", {"BFD_PASSWORD_CLEARTEXT"}),
    (3784, b"\x20\x40\3\x18" + bytes(20), set()),
    (3222, b"\1\0\0\1\0\0" + bytes(6) + b"\3\x0a\1\6s3cret", {"GLBP_PASSWORD_CLEARTEXT"}),
    (123, b"\x23" + bytes(47) + b"\0\0\0\1" + b"d" * 16, {"NTP_KEYED_MD5_RFC8573"}),
    (123, b"\x23" + bytes(47), set()),
    (5060, b"REGISTER sip:x SIP/2.0\r\nAuthorization: Digest username=\"b\", response=\"0a\"\r\n\r\n",
     {"HTTP_DIGEST_HASH_OPEN_TO_GUESSING"}),
])
def test_udp_protocols(tmp_path, port, payload, expected) -> None:
    assert ip(tmp_path, udp(A, port, B, port, payload)) == expected


@pytest.mark.parametrize(("algorithm", "expected"), [
    (5, {"DNSSEC_SIGNED_WITH_RSASHA1"}), (13, set())])
def test_dnssec_algorithm(tmp_path, algorithm, expected) -> None:
    record = b"\1x\0\0\x30\0\x01\0\0\0\x3c\0\x0c\1\1\3" + bytes([algorithm]) + b"k" * 8
    answer = b"\0\1\x80\0\0\0\0\1\0\0\0\0" + record
    assert ip(tmp_path, udp(B, 53, A, 4000, answer)) == expected


def packet(protocol: int, body: bytes) -> bytes:
    out = dpkt.ip.IP(src=_ip(A), dst=_ip(B), p=protocol, ttl=1, data=body)
    out.len = 20 + len(body)
    return bytes(out)


@pytest.mark.parametrize(("protocol", "body", "expected"), [
    (89, b"\2\1\0\x2c" + bytes(10) + b"\0\1s3cret\0\0" + bytes(20), {"OSPF_PASSWORD_CLEARTEXT"}),
    (89, b"\2\1\0\x2c" + bytes(10) + b"\0\2\0\0\1\x10" + bytes(24), {"ROUTING_KEYED_MD5_RFC6151"}),
    (89, b"\2\1\0\x2c" + bytes(10) + b"\0\2\0\0\1\x20" + bytes(24), set()),  # HMAC-SHA-256
    (89, b"\2\1\0\x2c" + bytes(40), set()),
    (112, b"\x21\1\x64\1\1\1\0\0" + bytes(4) + b"s3cret\0\0", {"VRRP_PASSWORD_CLEARTEXT"}),
    (112, b"\x21\1\x64\1\0\1\0\0" + bytes(12), set()),
    (88, b"\2\5" + bytes(18) + b"\0\2\0\x28\0\2\0\x10" + bytes(32), {"ROUTING_KEYED_MD5_RFC6151"}),
    (88, b"\2\5" + bytes(18) + b"\0\1\0\x0c" + bytes(8), set()),
])
def test_routing_protocols(tmp_path, protocol, body, expected) -> None:
    assert ip(tmp_path, packet(protocol, body)) == expected


@pytest.mark.parametrize(("body", "expected"), [
    (b"\xc0\x23\1\1\0\x10\3bob\7hunter2", {"PPP_PAP_PASSWORD_CLEARTEXT"}),
    (b"\xc0\x23\2\1\0\5\0", set()),
    (b"\xc2\x23\2\1\0\x39\x31" + b"r" * 49 + b"bob", {"MS_CHAP_RESPONSE_DES"}),
    (b"\xc2\x23\2\1\0\x18\x10" + b"r" * 16 + b"bob", {"CHAP_MD5_RESPONSE_OPEN_TO_GUESSING"}),
])
def test_ppp(tmp_path, body, expected) -> None:
    assert ip(tmp_path, b"\xff\3" + body, linktype=9) == expected


STATION, NETWORK = b"\2\0\0\0\0\1", b"\2\0\0\0\0\2"


def frame(vector: bytes, body: bytes) -> bytes:
    return b"\x08\x41\0\0" + NETWORK + STATION + NETWORK + b"\0\0" + vector + body


def test_wep_and_repeated_vectors(tmp_path) -> None:
    weak = {"WIFI_FRAME_ENCRYPTED_WITH_WEP_RC4"}
    one, two = frame(b"\1\2\3\0", b"a" * 40), frame(b"\1\2\4\0", b"b" * 40)
    assert ip(tmp_path, one, two, one, linktype=105) == weak  # the third is a retransmission
    assert ip(tmp_path, one, frame(b"\1\2\3\0", b"b" * 40), linktype=105
              ) == weak | {"WEP_IV_REPEATED_SAME_KEYSTREAM"}
    ccmp = frame(b"\1\0\0\x20" + bytes(4), b"a" * 40)
    assert ip(tmp_path, ccmp, linktype=105) == set()


@pytest.mark.parametrize(("suite", "expected"), [(2, {"WIFI_NETWORK_ACCEPTS_TKIP_RC4"}), (4, set())])
def test_beacon(tmp_path, suite, expected) -> None:
    head = b"\x80\0\0\0" + b"\xff" * 6 + NETWORK * 2 + b"\0\0" + bytes(12) + b"\0\3lab"
    cipher = b"\0\x0f\xac" + bytes([suite])
    rsn = b"\1\0" + b"\0\x0f\xac\4" + b"\1\0" + cipher + b"\1\0\0\x0f\xac\2\0\0"
    assert ip(tmp_path, head + b"\x30" + bytes([len(rsn)]) + rsn, linktype=105) == expected


@pytest.mark.parametrize(("linktype", "head"), [
    (104, b"\x0f\0\x08\0"), (107, b"\x18\x41\3\xcc"), (109, bytes(12)), (117, b"\x3d" + bytes(63)),
    (163, struct.pack(">II", 0x80211001, 64) + bytes(56)), (192, b"\0\0\x08\0\x65\0\0\0"),
    (239, b"\2\0\0\0\x05\0\x0a\0x\0\0\0"), (258, struct.pack("<III", 108, 1, 101) + bytes(96)),
])
def test_more_link_types(tmp_path, linktype, head) -> None:
    clear = packet(17, dpkt.udp.UDP(sport=1985, dport=1985, ulen=28,
                                    data=b"\0\0\x10\3\x0a\x78\1\0s3cret\0\0" + bytes(4)).pack())
    if linktype == 163:
        head += b"\x08\0\0\0" + bytes(20) + b"\xaa\xaa\3\0\0\0\x08\0"
    if linktype == 239:
        head += struct.pack("<HH", len(clear) + 4, 9)
    assert ip(tmp_path, head + clear, linktype=linktype) == {"HSRP_PASSWORD_CLEARTEXT"}


def test_no_password_is_kept(tmp_path) -> None:
    result = scan(tmp_path, raw_pcap([packet(112, b"\x21\1\x64\1\1\1\0\0" + bytes(4) + b"s3cret\0\0")]),
                  "a.pcap")
    assert all("s3cret" not in f.model_dump_json() for f in result.findings)
    assert Fingerprinter().fingerprint("source", b"s3cret") != Fingerprinter().fingerprint(
        "source", b"s3cret")  # a new secret key for each scan


@pytest.mark.parametrize("cut", range(1, 40, 3))
def test_damaged_messages_do_not_stop_the_scan(tmp_path, cut) -> None:
    packets = [packet(p, bytes(range(1, 60))[:cut]) for p in (88, 89, 112)]
    packets += [udp(A, p, B, p, b"\1\2" + bytes(range(cut))) for p in
                (53, 123, 520, 1812, 1985, 3222, 3784, 5060)]
    ip(tmp_path, *packets)
    for linktype in (9, 104, 105, 107, 117, 119, 163, 192, 239, 258):
        ip(tmp_path, bytes(range(1, 60))[:cut], b"\x80\0" + bytes(range(cut)), linktype=linktype)


def test_logons_inside_other_messages(tmp_path) -> None:
    pap = b"\1\1\0\x10\3bob\7hunter2"[:16]
    pap = pap[:3] + bytes([len(pap)]) + pap[4:]
    options = b"\x32\x10\0\x20" + bytes(12) + b"\x84\0\x15\x80\xc0\x23" + bytes([len(pap)]) + pap
    assert ip(tmp_path, udp(A, 2123, B, 2123, options)) == {"PPP_PAP_PASSWORD_CLEARTEXT"}
    tight = [("s", b"RFB 003.008\n"), ("c", b"RFB 003.008\n"), ("s", b"\1\x10"), ("c", b"\x10"),
             ("s", bytes(4) + b"\0\0\0\1" + bytes(16)), ("c", b"\0\0\0\2"), ("s", b"r" * 16)]
    assert tcp(tmp_path, 5901, *tight) == {"VNC_AUTHENTICATION_DES_8_CHARACTERS"}


def test_tcp_md5_without_the_start_of_the_connection(tmp_path) -> None:
    def segment(options: bytes) -> bytes:
        head = dpkt.tcp.TCP(sport=40000, dport=179, seq=1, ack=1, flags=16, opts=options)
        head.off = 5 + len(options) // 4
        return packet(6, bytes(head))

    assert ip(tmp_path, segment(b"\x13\x12" + b"d" * 16 + b"\1\1")
              ) == {"TCP_MD5_SIGNATURE_OBSOLETE_RFC5925"}
    assert ip(tmp_path, segment(b"\x08\x0a\x13\x12" + bytes(6) + b"\1\1")) == set()  # a timestamp


@pytest.mark.parametrize(("banner", "expected"), [
    (b"SSH-1.5-OpenSSH_4.3", {"SSH_PROTOCOL_1_SERVER"}),
    (b"SSH-1.99-OpenSSH_4.3", {"SSH_SERVER_STILL_ACCEPTS_PROTOCOL_1"}),
    (b"SSH-v2.8.1-linux_amd64", set()), (b"SSH-2.0-OpenSSH_9.6", set())])
def test_ssh_version(tmp_path, banner, expected) -> None:
    assert tcp(tmp_path, 22, ("s", banner + b"\r\n"), ("c", b"SSH-2.0-x\r\n")) == expected


def test_tacacs_answers_only(tmp_path) -> None:
    packet = b"\xc0\1\2\0\0\0\0\7\0\0\0\x10" + b"x" * 16
    assert tcp(tmp_path, 49, ("s", packet)) == {"TACACS_MD5_OBFUSCATION_RFC8907"}
