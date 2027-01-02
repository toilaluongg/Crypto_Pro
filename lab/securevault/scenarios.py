"""Labeled SecureVault capture scenarios (ground truth = the flaw injected into the lab)."""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from .net import Capture, TcpConnection
from .protocols import PROTOCOL_SCENARIOS
from .system import APP_IP, CLIENT_IP, Profile, SecureVaultLab

Phase = Callable[[SecureVaultLab, Capture, dict], None]


def _kx(lab: SecureVaultLab, cap: Capture, state: dict) -> None:
    state["key_id"] = lab.key_exchange(cap)


def _encrypt(lab: SecureVaultLab, cap: Capture, state: dict) -> None:
    lab.send_messages(cap, state["key_id"], 3)


def _restart_encrypt(lab: SecureVaultLab, cap: Capture, state: dict) -> None:
    lab.counter = 0  # process restart loses in-memory nonce counter
    lab.send_messages(cap, state["key_id"], 3)


def _kms(lab: SecureVaultLab, cap: Capture, state: dict) -> None:
    lab.kms_store_key(cap, state["key_id"])


def _probe(lab: SecureVaultLab, cap: Capture, state: dict) -> None:
    lab.padding_oracle_probe(cap, state["key_id"])


STANDARD: list[tuple[str, Phase]] = [
    ("01-key-exchange", _kx),
    ("02-encrypt-decrypt", _encrypt),
    ("03-kms-store-key", _kms),
    ("04-encrypt-decrypt-later", _encrypt),
]

SCENARIOS: dict[str, tuple[Profile, list[tuple[str, Phase]]]] = {
    "hardened-tls13": (Profile("hardened-tls13"), STANDARD),
    "hardened-tls12-ecdhe": (Profile("hardened-tls12-ecdhe", tls_mode="tls12_ecdhe"), STANDARD),
    "safe-counter-nonce-persistent": (Profile("safe-counter-nonce-persistent",
                                              counter_nonce=True), STANDARD),
    "safe-kms-wrapped-key-cleartext": (Profile("safe-kms-wrapped-key-cleartext",
                                               kms_transport="plain"), STANDARD),
    "fixed-nonce": (Profile("fixed-nonce", fixed_nonce=True, expected_rules=["KN003"]),
                    STANDARD),
    "counter-reset-on-restart": (
        Profile("counter-reset-on-restart", counter_nonce=True, expected_rules=["KN004"]),
        [("01-key-exchange", _kx), ("02-encrypt-decrypt", _encrypt),
         ("03-kms-store-key", _kms), ("04-after-service-restart", _restart_encrypt)],
    ),
    "time-derived-nonce": (Profile("time-derived-nonce", time_nonce=True,
                                   expected_rules=["KN002"]), STANDARD),
    "short-gcm-nonce": (Profile("short-gcm-nonce", short_nonce=True, expected_rules=["KN008"]),
                        STANDARD),
    "static-server-ecdh": (
        Profile("static-server-ecdh", static_server_ecdh=True, expected_rules=["KN012"]),
        [("01-key-exchange", _kx), ("02-encrypt-decrypt", _encrypt),
         ("03-key-exchange-again", _kx), ("04-key-exchange-third", _kx)],
    ),
    "weak-ffdh-1024": (Profile("weak-ffdh-1024", weak_ffdh=True, expected_rules=["KN012"]),
                       STANDARD),
    "kms-raw-key-cleartext": (
        Profile("kms-raw-key-cleartext", kms_transport="plain", kms_raw_key=True,
                expected_rules=["KN009"]),
        STANDARD,
    ),
    "aes-ecb": (Profile("aes-ecb", ecb=True, expected_rules=["KN013"]), STANDARD),
    "cbc-padding-oracle": (
        Profile("cbc-padding-oracle", cbc_padding_oracle=True, expected_rules=["KN014"]),
        [("01-key-exchange", _kx), ("02-encrypt-decrypt", _encrypt),
         ("03-kms-store-key", _kms), ("04-attacker-tamper-probe", _probe)],
    ),
    "expired-key-still-used": (
        Profile("expired-key-still-used", expired_key_use=True, expected_rules=["KN006"]),
        [("01-key-exchange", _kx), ("02-kms-store-key", _kms),
         ("03-encrypt-after-expiry", _encrypt)],
    ),
    "weak-cert-rsa1024-expired": (
        Profile("weak-cert-rsa1024-expired", tls_mode="tls12_ecdhe",
                tls_cert="rsa1024_expired", expected_rules=["KN015"]),
        STANDARD,
    ),
    "tls12-static-rsa": (
        Profile("tls12-static-rsa", tls_mode="tls12_static_rsa", expected_rules=["KN010"]),
        STANDARD,
    ),
    "tls12-dhe-1024": (
        Profile("tls12-dhe-1024", tls_mode="tls12_dhe1024", expected_rules=["KN012"]),
        STANDARD,
    ),
    "plaintext-app-cleartext-transport": (
        Profile("plaintext-app-cleartext-transport", transport="plain", kms_transport="plain"),
        STANDARD,
    ),
}

HANDCRAFTED: dict[str, list[str]] = {
    "tls-downgrade-rc4": ["KN010", "KN011"],
    **{name: rules for name, (rules, _) in PROTOCOL_SCENARIOS.items()},
}


def expected_rules(name: str) -> list[str]:
    if name in HANDCRAFTED:
        return list(HANDCRAFTED[name])
    return list(SCENARIOS[name][0].expected_rules)


def generate_scenario(name: str, outdir: Path, seed: int, start: datetime) -> list[str]:
    outdir.mkdir(parents=True, exist_ok=True)
    if name in PROTOCOL_SCENARIOS:
        PROTOCOL_SCENARIOS[name][1](outdir, start)
        return HANDCRAFTED[name]
    if name in HANDCRAFTED:
        _handcrafted_downgrade(outdir, start)
        return HANDCRAFTED[name]
    profile, phases = SCENARIOS[name]
    profile = replace(profile)
    work = outdir / ".work"
    work.mkdir(exist_ok=True)
    lab = SecureVaultLab(profile, seed, start, work)
    state: dict = {}
    for index, (phase_name, phase) in enumerate(phases):
        capture = Capture(start + timedelta(minutes=10 * index))
        phase(lab, capture, state)
        (outdir / f"{phase_name}.pcapng").write_bytes(capture.write())
    if lab.keylog.exists():
        (outdir / "sslkeylog.txt").write_bytes(lab.keylog.read_bytes())
    for item in work.iterdir():
        item.unlink()
    work.rmdir()
    return profile.expected_rules


# ---------------------------------------------------------------- hand-crafted TLS
def _vec(data: bytes, size: int) -> bytes:
    return len(data).to_bytes(size, "big") + data


def _handshake(msg_type: int, body: bytes) -> bytes:
    return bytes([msg_type]) + len(body).to_bytes(3, "big") + body


def _record(content_type: int, version: int, body: bytes) -> bytes:
    return bytes([content_type]) + version.to_bytes(2, "big") + _vec(body, 2)


def _handcrafted_downgrade(outdir: Path, start: datetime) -> None:
    """ClientHello offering TLS1.3/1.2; server answers TLS1.0 + RC4 (modern OpenSSL refuses)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "legacy.securevault.lab")])
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(start - timedelta(days=10)).not_valid_after(start + timedelta(days=300))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    supported_versions = b"\x00\x2b" + _vec(_vec(b"\x03\x04\x03\x03\x03\x01", 1), 2)
    client_hello = _handshake(
        1,
        b"\x03\x03" + os.urandom(32) + _vec(b"", 1)
        + _vec(b"\x13\x01\xc0\x2f\x00\x05\x00\x2f", 2) + _vec(b"\x00", 1)
        + _vec(supported_versions, 2),
    )
    certificate = _handshake(11, _vec(_vec(der, 3), 3))
    done = _handshake(14, b"")
    for index in range(2):
        server_hello = _handshake(
            2, b"\x03\x01" + os.urandom(32) + _vec(b"", 1) + b"\x00\x05\x00"
        )
        capture = Capture(start + timedelta(minutes=10 * index))
        conn = TcpConnection(capture, CLIENT_IP, 41000 + index, APP_IP, 8443, 1000 + index)
        conn.send("c", _record(22, 0x0301, client_hello))
        conn.send("s", _record(22, 0x0301, server_hello + certificate + done))
        conn.send("c", _record(22, 0x0301, _handshake(16, _vec(os.urandom(256), 2)))
                  + _record(20, 0x0301, b"\x01") + _record(22, 0x0301, os.urandom(36)))
        conn.send("s", _record(20, 0x0301, b"\x01") + _record(22, 0x0301, os.urandom(36)))
        conn.send("c", _record(23, 0x0301, os.urandom(180)))
        conn.send("s", _record(23, 0x0301, os.urandom(420)))
        conn.close()
        (outdir / f"0{index + 1}-legacy-client-session.pcapng").write_bytes(capture.write())
