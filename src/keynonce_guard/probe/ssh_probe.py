"""Read-only SSH probe: server banner and KEXINIT only, then disconnect.

The probe sends its own identification string and a KEXINIT listing modern algorithms first (so
the negotiated result reflects a current client) and then legacy ones. It never performs the key
exchange, never authenticates and never opens a channel.
"""

from __future__ import annotations

import secrets
import socket
from dataclasses import dataclass, field

from .recorder import RecordedConnection

CLIENT_ID = b"SSH-2.0-KeyNonceGuard_Probe_1.0\r\n"
CLIENT_LISTS = (
    ("sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256,curve25519-sha256,"
    "curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,"
    "diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,"
    "diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha256,"
    "diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1,diffie-hellman-group1-sha1,"
    "ext-info-c,kex-strict-c-v00@openssh.com"),
    ("ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,"
    "rsa-sha2-256,ssh-rsa,ssh-dss"),
    ("chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,"
    "aes192-ctr,aes256-ctr,aes128-cbc,aes256-cbc,3des-cbc"),
    None,  # enc s2c = enc c2s
    ("hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com,"
    "hmac-sha2-256,hmac-sha2-512,hmac-sha1,hmac-sha1-96,hmac-md5"),
    None,
    "none,zlib@openssh.com",
    None,
    "",
    "",
)


def build_kexinit() -> bytes:
    payload = bytes([20]) + secrets.token_bytes(16)
    previous = ""
    for item in CLIENT_LISTS:
        value = previous if item is None else item
        payload += len(value).to_bytes(4, "big") + value.encode()
        previous = value
    payload += b"\x00" + b"\x00\x00\x00\x00"
    padding = 8 - ((len(payload) + 5) % 8)
    if padding < 4:
        padding += 8
    packet = bytes([padding]) + payload + secrets.token_bytes(padding)
    return len(packet).to_bytes(4, "big") + packet


@dataclass
class SshProbeResult:
    banner: str | None = None
    kexinit_received: bool = False
    error: str | None = None
    connection: RecordedConnection | None = field(default=None, repr=False)

    def public(self) -> dict[str, object]:
        return {"variant": "ssh-kexinit", "banner": self.banner,
                "kexinit_received": self.kexinit_received, "error": self.error}


def _find_banner(buffer: bytes) -> tuple[str | None, int]:
    pos = 0
    while True:
        end = buffer.find(b"\n", pos)
        if end < 0:
            return None, 0
        line = buffer[pos:end].rstrip(b"\r")
        if line.startswith(b"SSH-"):
            return line.decode("ascii", "replace")[:255], end + 1
        pos = end + 1


def probe_ssh(address: str, port: int, timeout: float,
              sock: socket.socket | None = None, rec: RecordedConnection | None = None,
              initial: bytes = b"") -> SshProbeResult:
    result = SshProbeResult()
    if sock is None:
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((address, port))
        except OSError as exc:
            result.error = f"connect_failed:{type(exc).__name__}"
            sock.close()
            return result
        local = sock.getsockname()
        rec = RecordedConnection(client=(local[0], local[1]), server=(address, port))
    assert rec is not None
    result.connection = rec
    buffer = bytearray(initial)
    try:
        while result.banner is None and len(buffer) < 16384:
            banner, rest = _find_banner(bytes(buffer))
            if banner:
                result.banner = banner
                break
            data = sock.recv(4096)
            if not data:
                break
            rec.received(data)
            buffer += data
        if result.banner is None:
            result.error = "no_ssh_banner"
            return result
        sock.sendall(CLIENT_ID)
        rec.sent(CLIENT_ID)
        _, rest = _find_banner(bytes(buffer))
        while len(buffer) < 64 * 1024:
            if len(buffer) >= rest + 5:
                length = int.from_bytes(buffer[rest : rest + 4], "big")
                if len(buffer) >= rest + 4 + length:
                    result.kexinit_received = buffer[rest + 5] == 20
                    break
            data = sock.recv(16384)
            if not data:
                break
            rec.received(data)
            buffer += data
        kexinit = build_kexinit()
        sock.sendall(kexinit)
        rec.sent(kexinit)
    except OSError as exc:
        result.error = f"io_error:{type(exc).__name__}"
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return result
