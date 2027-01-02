"""Hand-crafted protocol captures for flaws a modern stack refuses to produce on demand.

Each generator writes byte-accurate protocol framing (SSH binary packets, TLS records, HTTP,
FTP, SMTP) into pcapng through the same simulated network as the SecureVault lab. Secrets are
random throw-away values generated per run.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path

from .net import Capture, TcpConnection
from .system import APP_IP, CLIENT_IP, KMS_IP

BASTION_IP = "10.20.0.40"
MAIL_IP = "10.20.0.50"


# ------------------------------------------------------------------------------ SSH
def _name_list(items: list[str]) -> bytes:
    raw = ",".join(items).encode()
    return len(raw).to_bytes(4, "big") + raw


def _ssh_packet(payload: bytes) -> bytes:
    padding = 8 - ((len(payload) + 5) % 8)
    padding += 8 if padding < 4 else 0
    length = 1 + len(payload) + padding
    return length.to_bytes(4, "big") + bytes([padding]) + payload + os.urandom(padding)


def _kexinit(kex: list[str], hostkey: list[str], enc: list[str], mac: list[str]) -> bytes:
    payload = bytes([20]) + os.urandom(16)
    for items in (kex, hostkey, enc, enc, mac, mac, ["none"], ["none"], [], []):
        payload += _name_list(items)
    return _ssh_packet(payload + b"\x00" + b"\x00\x00\x00\x00")


def _ssh_session(outdir: Path, start: datetime, index: int, server_banner: bytes,
                 client: dict[str, list[str]], server: dict[str, list[str]]) -> None:
    capture = Capture(start + timedelta(minutes=10 * index))
    conn = TcpConnection(capture, CLIENT_IP, 50200 + index, BASTION_IP, 22, 7000 + index)
    conn.send("s", server_banner + b"\r\n")
    conn.send("c", b"SSH-2.0-OpenSSH_9.6\r\n")
    conn.send("s", _kexinit(**server))
    conn.send("c", _kexinit(**client))
    # Key exchange and encrypted transport: opaque bytes after NEWKEYS.
    conn.send("c", _ssh_packet(bytes([30]) + os.urandom(36)))
    conn.send("s", _ssh_packet(bytes([31]) + os.urandom(300)))
    conn.send("c", _ssh_packet(bytes([21])))
    conn.send("s", _ssh_packet(bytes([21])))
    conn.send("c", os.urandom(96))
    conn.send("s", os.urandom(160))
    conn.close()
    (outdir / f"0{index + 1}-ssh-admin-session.pcapng").write_bytes(capture.write())


MODERN_CLIENT = {
    "kex": ["curve25519-sha256", "ecdh-sha2-nistp256", "kex-strict-c-v00@openssh.com"],
    "hostkey": ["ssh-ed25519", "rsa-sha2-512"],
    "enc": ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr"],
    "mac": ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"],
}


def ssh_weak_legacy(outdir: Path, start: datetime) -> None:
    """A legacy bastion that only speaks SHA-1 DH group1, DSA host keys, 3DES-CBC, HMAC-MD5."""
    legacy_client = {
        "kex": ["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"],
        "hostkey": ["ssh-dss", "ssh-rsa"],
        "enc": ["3des-cbc", "aes128-cbc"],
        "mac": ["hmac-md5", "hmac-sha1"],
    }
    server = {
        "kex": ["diffie-hellman-group1-sha1"],
        "hostkey": ["ssh-dss"],
        "enc": ["3des-cbc"],
        "mac": ["hmac-md5"],
    }
    for index in range(2):
        _ssh_session(outdir, start, index, b"SSH-2.0-OpenSSH_4.3", legacy_client, server)


def ssh_modern_strict(outdir: Path, start: datetime) -> None:
    server = {
        "kex": ["curve25519-sha256", "kex-strict-s-v00@openssh.com"],
        "hostkey": ["ssh-ed25519"],
        "enc": ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"],
        "mac": ["hmac-sha2-256-etm@openssh.com"],
    }
    for index in range(2):
        _ssh_session(outdir, start, index, b"SSH-2.0-OpenSSH_9.6", MODERN_CLIENT, server)


# ------------------------------------------------------------------------------ TLS 1.2 GCM
def _vec(data: bytes, size: int) -> bytes:
    return len(data).to_bytes(size, "big") + data


def _handshake(msg_type: int, body: bytes) -> bytes:
    return bytes([msg_type]) + len(body).to_bytes(3, "big") + body


def _record(content_type: int, body: bytes) -> bytes:
    return bytes([content_type]) + b"\x03\x03" + _vec(body, 2)


def _tls12_gcm(outdir: Path, start: datetime, reuse_explicit_nonce: bool) -> None:
    """TLS 1.2 ECDHE-RSA-AES128-GCM. The buggy stack resets its 64-bit explicit nonce for
    every record (a known embedded-TLS bug class), so the GCM nonce repeats under one key."""
    renegotiation_info = b"\xff\x01" + _vec(b"\x00", 2)
    groups = b"\x00\x0a" + _vec(_vec(b"\x00\x1d\x00\x17", 2), 2)
    client_hello = _handshake(
        1, b"\x03\x03" + os.urandom(32) + _vec(b"", 1) + _vec(b"\xc0\x2f\xc0\x30", 2)
        + _vec(b"\x00", 1) + _vec(renegotiation_info + groups, 2),
    )
    for index in range(2):
        server_hello = _handshake(
            2, b"\x03\x03" + os.urandom(32) + _vec(b"", 1) + b"\xc0\x2f\x00"
            + _vec(renegotiation_info, 2),
        )
        ske = _handshake(12, b"\x03\x00\x1d" + _vec(os.urandom(32), 1) + b"\x08\x04"
                         + _vec(os.urandom(256), 2))
        capture = Capture(start + timedelta(minutes=10 * index))
        conn = TcpConnection(capture, CLIENT_IP, 43000 + index, KMS_IP, 9443, 3000 + index)
        conn.send("c", _record(22, client_hello))
        conn.send("s", _record(22, server_hello + ske + _handshake(14, b"")))
        conn.send("c", _record(22, _handshake(16, _vec(os.urandom(32), 1)))
                  + _record(20, b"\x01") + _record(22, os.urandom(8) + os.urandom(32)))
        conn.send("s", _record(20, b"\x01") + _record(22, os.urandom(8) + os.urandom(32)))
        counter = int.from_bytes(os.urandom(4), "big")
        for message in range(6):
            explicit = (b"\x00" * 8) if reuse_explicit_nonce else (counter + message).to_bytes(
                8, "big")
            conn.send("c", _record(23, explicit + os.urandom(120 + message) + os.urandom(16)))
            explicit_s = (b"\x00" * 8) if reuse_explicit_nonce else (
                counter + 1000 + message).to_bytes(8, "big")
            conn.send("s", _record(23, explicit_s + os.urandom(200) + os.urandom(16)))
        conn.close()
        (outdir / f"0{index + 1}-kms-tls12-session.pcapng").write_bytes(capture.write())


def tls12_gcm_explicit_nonce_reuse(outdir: Path, start: datetime) -> None:
    _tls12_gcm(outdir, start, reuse_explicit_nonce=True)


def tls12_gcm_counter_nonce(outdir: Path, start: datetime) -> None:
    _tls12_gcm(outdir, start, reuse_explicit_nonce=False)


# ------------------------------------------------------------------------------ HTTP / JWT
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwt_alg_none_cleartext(outdir: Path, start: datetime) -> None:
    """API accepts an unsigned JWT (alg=none) sent over plain HTTP."""
    header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    for index in range(2):
        claims = _b64url(json.dumps({"sub": f"user-{secrets.token_hex(4)}", "role": "admin",
                                     "iat": int(start.timestamp()) + index}).encode())
        token = f"{header}.{claims}."
        capture = Capture(start + timedelta(minutes=10 * index))
        conn = TcpConnection(capture, CLIENT_IP, 44000 + index, APP_IP, 8080, 4000 + index)
        body = json.dumps({"key_id": "vault-key-7", "action": "decrypt"}).encode()
        conn.send("c", b"POST /api/v1/vault/decrypt HTTP/1.1\r\nHost: vault.lab\r\n"
                  b"Authorization: Bearer " + token.encode() + b"\r\n"
                  b"Content-Type: application/json\r\nContent-Length: "
                  + str(len(body)).encode() + b"\r\n\r\n" + body)
        reply = json.dumps({"status": "ok"}).encode()
        conn.send("s", b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                  + str(len(reply)).encode() + b"\r\n\r\n" + reply)
        conn.close()
        (outdir / f"0{index + 1}-api-call.pcapng").write_bytes(capture.write())


# ------------------------------------------------------------------------------ FTP / SMTP
def ftp_cleartext_login(outdir: Path, start: datetime) -> None:
    """Backup job pulls key archives over FTP with USER/PASS in the clear."""
    for index in range(2):
        capture = Capture(start + timedelta(minutes=10 * index))
        conn = TcpConnection(capture, APP_IP, 45000 + index, KMS_IP, 21, 5000 + index)
        conn.send("s", b"220 backup FTP ready\r\n")
        conn.send("c", b"USER backup\r\n")
        conn.send("s", b"331 Password required\r\n")
        conn.send("c", b"PASS " + secrets.token_urlsafe(12).encode() + b"\r\n")
        conn.send("s", b"230 Logged in\r\n")
        conn.send("c", b"RETR keys-archive.tar.gz.enc\r\n")
        conn.send("s", b"150 Opening data connection\r\n226 Transfer complete\r\n")
        conn.close()
        (outdir / f"0{index + 1}-key-backup-ftp.pcapng").write_bytes(capture.write())


def smtp_starttls_auth(outdir: Path, start: datetime) -> None:
    """Negative control: SMTP upgrades with STARTTLS before AUTH (credentials stay encrypted)."""
    for index in range(2):
        capture = Capture(start + timedelta(minutes=10 * index))
        conn = TcpConnection(capture, APP_IP, 46000 + index, MAIL_IP, 587, 6000 + index)
        conn.send("s", b"220 mail.lab ESMTP\r\n")
        conn.send("c", b"EHLO vault.lab\r\n")
        conn.send("s", b"250-mail.lab\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n")
        conn.send("c", b"STARTTLS\r\n")
        conn.send("s", b"220 Ready to start TLS\r\n")
        conn.send("c", _record(22, os.urandom(180)))
        conn.send("s", _record(22, os.urandom(900)))
        conn.send("c", _record(23, os.urandom(64)))
        conn.close()
        (outdir / f"0{index + 1}-alert-mail.pcapng").write_bytes(capture.write())


Generator = Callable[[Path, datetime], None]
PROTOCOL_SCENARIOS: dict[str, tuple[list[str], Generator]] = {
    "ssh-weak-legacy": (["KN016"], ssh_weak_legacy),
    "ssh-modern-strict": ([], ssh_modern_strict),
    "tls12-gcm-explicit-nonce-reuse": (["KN004"], tls12_gcm_explicit_nonce_reuse),
    "tls12-gcm-counter-nonce": ([], tls12_gcm_counter_nonce),
    "jwt-alg-none-cleartext": (["KN017", "KN018"], jwt_alg_none_cleartext),
    "ftp-cleartext-login": (["KN018"], ftp_cleartext_login),
    "smtp-starttls-auth": ([], smtp_starttls_auth),
}
