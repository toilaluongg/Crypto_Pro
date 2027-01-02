"""Local TLS/SSH servers used as authorized probe targets in tests (loopback only)."""

from __future__ import annotations

import datetime as dt
import socket
import ssl
import tempfile
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def make_cert(directory: Path, bits: int = 2048, digest=None, expired: bool = False) -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.UTC)
    start, end = ((now - dt.timedelta(days=400), now - dt.timedelta(days=30)) if expired
                  else (now - dt.timedelta(days=1), now + dt.timedelta(days=90)))
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, digest or hashes.SHA256())
    )
    cert_path, key_path = directory / f"cert{bits}.pem", directory / f"key{bits}.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.TraditionalOpenSSL,
                                           serialization.NoEncryption()))
    return str(cert_path), str(key_path)


class _Server:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop.set()
        self.thread.join(2)
        self.sock.close()

    def _loop(self) -> None:
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except (TimeoutError, OSError):
                continue
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:  # pragma: no cover - overridden
        conn.close()


class TlsServer(_Server):
    def __init__(self, weak: bool, workdir: Path | None = None) -> None:
        super().__init__()
        directory = workdir or Path(tempfile.mkdtemp())
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if weak:
            cert, key = make_cert(directory, 1024, expired=True)
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            ctx.options &= ~ssl.OP_NO_TLSv1 & ~ssl.OP_NO_TLSv1_1
        else:
            cert, key = make_cert(directory, 2048)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
        ctx.load_cert_chain(cert, key)
        self.ctx = ctx

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(3)
        try:
            with self.ctx.wrap_socket(conn, server_side=True) as tls:
                tls.recv(1)
        except (OSError, ssl.SSLError):
            pass
        finally:
            conn.close()


def _kexinit(lists: list[str]) -> bytes:
    payload = bytes([20]) + b"\x11" * 16
    for item in lists:
        payload += len(item).to_bytes(4, "big") + item.encode()
    payload += b"\x00\x00\x00\x00\x00"
    padding = 8 - ((len(payload) + 5) % 8)
    padding += 8 if padding < 4 else 0
    packet = bytes([padding]) + payload + b"\x00" * padding
    return len(packet).to_bytes(4, "big") + packet


class SshServer(_Server):
    def __init__(self, banner: str, kex: str, hostkey: str, enc: str, mac: str) -> None:
        super().__init__()
        self.banner = banner.encode() + b"\r\n"
        self.kex = _kexinit([kex, hostkey, enc, enc, mac, mac, "none", "none", "", ""])

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(3)
        try:
            conn.sendall(self.banner)
            conn.recv(256)
            conn.sendall(self.kex)
            conn.recv(4096)
        except OSError:
            pass
        finally:
            conn.close()
