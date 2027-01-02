"""Read-only TLS handshake probes.

Two kinds of probe run against an authorized endpoint:

* a real handshake with the platform TLS library (TLS 1.3/1.2) whose per-connection key log stays
  in memory so the capture analyzer can read the encrypted TLS 1.3 certificate; no application
  data is ever sent;
* hand-built ClientHellos that only offer one legacy version or one weak cipher family. The probe
  reads the server's reply (ServerHello ... ServerHelloDone, or an alert) and closes. Acceptance
  of such an offer is direct evidence of what the server still allows.
"""

from __future__ import annotations

import ipaddress
import os
import secrets
import socket
import ssl
import tempfile
from dataclasses import dataclass, field

from ..capture.tls import (
    VERSION_NAMES,
    Malformed,
    iter_handshake_messages,
    parse_records,
    parse_server_hello,
    suite_info,
)
from .recorder import RecordedConnection

MAX_REPLY_BYTES = 96 * 1024
HS_SERVER_HELLO = 2
HS_SERVER_HELLO_DONE = 14
ALERT = 21
HANDSHAKE = 22

ECDHE_CBC = [0xC013, 0xC014, 0xC009, 0xC00A, 0x002F, 0x0035, 0x000A]
LEGACY_OFFERS: dict[str, tuple[int, list[int]]] = {
    "legacy-ssl3": (0x0300, [0x002F, 0x0035, 0x000A, 0x0005, 0x0004]),
    "legacy-tls1.0": (0x0301, ECDHE_CBC),
    "legacy-tls1.1": (0x0302, ECDHE_CBC),
    "weak-cipher-rc4": (0x0303, [0xC011, 0xC007, 0x0005, 0x0004]),
    "weak-cipher-3des": (0x0303, [0xC012, 0xC008, 0x000A, 0x0016]),
    "weak-cipher-export-des": (0x0303, [0x0003, 0x0006, 0x0008, 0x0014, 0x0009, 0x0015]),
    "weak-cipher-null-anon": (0x0303, [0x0001, 0x0002, 0x003B, 0xC010, 0x0018, 0x001B,
                                       0x0034, 0xC018]),
    "static-rsa-kx": (0x0303, [0x009C, 0x009D, 0x003C, 0x003D, 0x002F, 0x0035]),
    "dhe-kx": (0x0303, [0x009E, 0x009F, 0x0067, 0x006B, 0x0033, 0x0039]),
}
GROUPS = [29, 23, 24, 25, 256, 257]
SIG_ALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
            0x0203, 0x0201]


@dataclass
class TlsProbeResult:
    variant: str
    offered: str
    accepted: bool
    version: str | None = None
    cipher_suite: str | None = None
    alert: int | None = None
    error: str | None = None
    connection: RecordedConnection | None = field(default=None, repr=False)

    def public(self) -> dict[str, object]:
        return {"variant": self.variant, "offered": self.offered, "accepted": self.accepted,
                "version": self.version, "cipher_suite": self.cipher_suite,
                "alert": self.alert, "error": self.error}


def _is_hostname(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return True
    return False


def _ext(ext_type: int, body: bytes) -> bytes:
    return ext_type.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body


def _vec(body: bytes, length_bytes: int) -> bytes:
    return len(body).to_bytes(length_bytes, "big") + body


def build_client_hello(version: int, suites: list[int], sni: str | None) -> bytes:
    exts = b""
    if sni:
        name = sni.encode("idna")
        exts += _ext(0, _vec(b"\x00" + _vec(name, 2), 2))
    exts += _ext(10, _vec(b"".join(g.to_bytes(2, "big") for g in GROUPS), 2))
    exts += _ext(11, _vec(b"\x00", 1))
    if version >= 0x0303:
        exts += _ext(13, _vec(b"".join(s.to_bytes(2, "big") for s in SIG_ALGS), 2))
    exts += _ext(0xFF01, b"\x00")
    body = (version.to_bytes(2, "big") + secrets.token_bytes(32) + b"\x00"
            + _vec(b"".join(s.to_bytes(2, "big") for s in suites), 2)
            + b"\x01\x00" + _vec(exts, 2))
    handshake = bytes([1]) + len(body).to_bytes(3, "big") + body
    record_version = min(version, 0x0301)
    return bytes([HANDSHAKE]) + record_version.to_bytes(2, "big") + _vec(handshake, 2)


def _connect(address: str, port: int, timeout: float) -> tuple[socket.socket, RecordedConnection]:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect((address, port))
    local = sock.getsockname()
    return sock, RecordedConnection(client=(local[0], local[1]), server=(address, port))


def _close(sock: socket.socket) -> None:
    try:
        sock.close()
    except OSError:
        pass


def probe_legacy(address: str, port: int, sni: str | None, variant: str,
                 timeout: float) -> TlsProbeResult:
    version, suites = LEGACY_OFFERS[variant]
    offered = f"{VERSION_NAMES.get(version, hex(version))}: " + ", ".join(
        suite_info(s).name for s in suites[:4])
    result = TlsProbeResult(variant, offered, False)
    try:
        sock, rec = _connect(address, port, timeout)
    except OSError as exc:
        result.error = f"connect_failed:{type(exc).__name__}"
        return result
    result.connection = rec
    try:
        hello = build_client_hello(version, suites, sni)
        sock.sendall(hello)
        rec.sent(hello)
        buffer = bytearray()
        while len(buffer) < MAX_REPLY_BYTES:
            try:
                data = sock.recv(16384)
            except TimeoutError:
                break
            if not data:
                break
            rec.received(data)
            buffer += data
            if _reply_complete(buffer, result):
                break
        _interpret(buffer, result)
    except OSError as exc:
        result.error = f"io_error:{type(exc).__name__}"
    finally:
        _close(sock)
    return result


def _reply_complete(buffer: bytearray, result: TlsProbeResult) -> bool:
    records = parse_records(buffer)
    if any(r.content_type == ALERT for r in records):
        return True
    blob = b"".join(r.body for r in records if r.content_type == HANDSHAKE)
    try:
        return any(t == HS_SERVER_HELLO_DONE for t, _ in iter_handshake_messages(blob))
    except Malformed:
        return False


def _interpret(buffer: bytearray, result: TlsProbeResult) -> None:
    records = parse_records(buffer)
    for record in records:
        if record.content_type == ALERT and len(record.body) >= 2:
            result.alert = record.body[1]
            break
    blob = b"".join(r.body for r in records if r.content_type == HANDSHAKE)
    try:
        messages = iter_handshake_messages(blob)
    except Malformed:
        messages = []
    for msg_type, body in messages:
        if msg_type == HS_SERVER_HELLO:
            try:
                hello = parse_server_hello(body)
            except Malformed:
                break
            result.accepted = True
            result.version = VERSION_NAMES.get(hello.version, f"0x{hello.version:04X}")
            result.cipher_suite = suite_info(hello.suite).name
            break


def probe_handshake(address: str, port: int, sni: str | None, variant: str, timeout: float,
                    keylog: bytearray) -> TlsProbeResult:
    """Full handshake with the platform TLS library; the key log is appended to ``keylog``."""
    max_version = ssl.TLSVersion.TLSv1_2 if variant == "tls1.2" else ssl.TLSVersion.MAXIMUM_SUPPORTED
    result = TlsProbeResult(variant, "TLS library default offer"
                            + (" (max TLS 1.2)" if variant == "tls1.2" else ""), False)
    workdir = tempfile.mkdtemp(prefix="kng-probe-")
    keylog_path = os.path.join(workdir, "keys")
    sock: socket.socket | None = None
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # the analyzer inspects the certificate itself
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = max_version
        ctx.keylog_filename = keylog_path
        try:
            sock, rec = _connect(address, port, timeout)
        except OSError as exc:
            result.error = f"connect_failed:{type(exc).__name__}"
            return result
        result.connection = rec
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = ctx.wrap_bio(incoming, outgoing, server_hostname=sni)

        def flush() -> None:
            data = outgoing.read()
            if data:
                assert sock is not None
                sock.sendall(data)
                rec.sent(data)

        try:
            for _ in range(64):
                try:
                    tls.do_handshake()
                    flush()
                    break
                except ssl.SSLWantReadError:
                    flush()
                    data = sock.recv(65536)
                    if not data:
                        raise ConnectionError("server closed during handshake") from None
                    rec.received(data)
                    incoming.write(data)
            result.accepted = True
            version = tls.version() or ""
            result.version = version.replace("TLSv", "TLS ") or None
            cipher = tls.cipher()
            result.cipher_suite = cipher[0] if cipher else None
            try:
                tls.unwrap()
            except (ssl.SSLWantReadError, ssl.SSLError):
                pass
            flush()
        except ssl.SSLError as exc:
            flush()
            result.error = f"tls_error:{exc.reason or type(exc).__name__}"
        except (OSError, ConnectionError) as exc:
            result.error = f"io_error:{type(exc).__name__}"
    finally:
        if sock is not None:
            _close(sock)
        try:
            with open(keylog_path, "rb") as handle:
                keylog += handle.read()
            os.remove(keylog_path)
        except OSError:
            pass
        try:
            os.rmdir(workdir)
        except OSError:
            pass
    return result


HANDSHAKE_VARIANTS = ("tls-default", "tls1.2")


def run_tls_probes(address: str, port: int, host: str, timeout: float, keylog: bytearray,
                   pace) -> list[TlsProbeResult]:
    sni = host if _is_hostname(host) else None
    results: list[TlsProbeResult] = []
    for variant in HANDSHAKE_VARIANTS:
        pace()
        results.append(probe_handshake(address, port, sni, variant, timeout, keylog))
        if results[0].error and results[0].error.startswith("connect_failed"):
            return results  # endpoint unreachable: do not keep knocking
    for variant in LEGACY_OFFERS:
        pace()
        results.append(probe_legacy(address, port, sni, variant, timeout))
    return results
