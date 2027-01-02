"""Old logon, routing and link protocols (K07.4 and the password forms of KN018).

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




def test_tacacs(tmp_path) -> None:
    def packet(flags: int) -> bytes:
        return b"\xc0\1\1" + bytes([flags]) + b"\0\0\0\7\0\0\0\x10" + b"x" * 16

    assert tcp(tmp_path, 49, ("c", packet(0)), ("s", b"k")) == {"TACACS_MD5_OBFUSCATION_RFC8907"}
    assert tcp(tmp_path, 49, ("c", packet(1)), ("s", b"k")) == {"TACACS_UNENCRYPTED_FLAG_CLEARTEXT"}
    assert tcp(tmp_path, 49, ("c", packet(1) + packet(0)), ("s", b"k")) == {
        "TACACS_UNENCRYPTED_FLAG_CLEARTEXT", "TACACS_MD5_OBFUSCATION_RFC8907"}
    assert tcp(tmp_path, 4949, ("c", packet(0)), ("s", b"k")) == set()




def radius(*attributes: tuple[int, bytes]) -> bytes:
    body = b"".join(bytes([k, len(v) + 2]) + v for k, v in attributes)
    return b"\1\7" + (20 + len(body)).to_bytes(2, "big") + b"R" * 16 + body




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
