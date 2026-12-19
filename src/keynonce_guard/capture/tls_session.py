"""TLS session reconstruction and optional in-memory decryption with an NSS key log.

Key log secrets, derived traffic keys and decrypted plaintext stay inside this module's objects
for the duration of one scan. Nothing here is persisted; callers receive plaintext streams only to
run deterministic dissectors and must not store the bytes.
"""

from __future__ import annotations

import bisect
import hashlib
import hmac
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from .reassembly import Connection, HalfStream
from .tls import (
    CT_APPDATA,
    CT_CCS,
    CT_HANDSHAKE,
    HS_CERTIFICATE,
    HS_CLIENT_HELLO,
    HS_SERVER_HELLO,
    HS_SERVER_KEY_EXCHANGE,
    ClientHello,
    Malformed,
    ServerHello,
    ServerKeyExchange,
    TlsRecord,
    iter_handshake_messages,
    looks_like_tls,
    parse_certificates,
    parse_client_hello,
    parse_records,
    parse_server_hello,
    parse_server_key_exchange,
    suite_info,
)

TLS13_LABELS = (
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
)


class KeyLog:
    """Parsed NSS key log held in mutable buffers so it can be wiped after the scan."""

    def __init__(self, raw: bytearray | None) -> None:
        self._secrets: dict[tuple[str, bytes], bytearray] = {}
        if not raw:
            return
        for line in bytes(raw).decode("ascii", "ignore").splitlines()[:50_000]:
            parts = line.strip().split()
            if len(parts) != 3 or parts[0].startswith("#"):
                continue
            label, random_hex, secret_hex = parts
            if label != "CLIENT_RANDOM" and label not in TLS13_LABELS:
                continue
            try:
                client_random = bytes.fromhex(random_hex)
                secret = bytearray.fromhex(secret_hex)
            except ValueError:
                continue
            if len(client_random) == 32 and 32 <= len(secret) <= 64:
                self._secrets[(label, client_random)] = secret

    def __bool__(self) -> bool:
        return bool(self._secrets)

    def get(self, label: str, client_random: bytes) -> bytes | None:
        value = self._secrets.get((label, client_random))
        return bytes(value) if value is not None else None

    def wipe(self) -> None:
        for value in self._secrets.values():
            for index in range(len(value)):
                value[index] = 0
        self._secrets.clear()


@dataclass
class TlsSession:
    connection: Connection
    client_hello: ClientHello | None = None
    client_hello_frame: int = 1
    server_hello: ServerHello | None = None
    server_hello_frame: int = 1
    certificates: list[bytes] = field(default_factory=list, repr=False)
    certificate_frame: int | None = None
    server_key_exchange: ServerKeyExchange | None = None
    ske_frame: int | None = None
    decrypt_status: str = "no_keylog"  # no_keylog | decrypted | key_missing | failed | unsupported
    plaintext_to_server: HalfStream | None = field(default=None, repr=False)
    plaintext_to_client: HalfStream | None = field(default=None, repr=False)
    protocol: str = "TLS"
    dtls_version: int | None = None
    # (direction, frame) of TLS 1.2 AES-GCM records whose explicit nonce repeats in-direction
    explicit_nonce_repeats: list[tuple[str, int]] = field(default_factory=list)

    @property
    def tls13(self) -> bool:
        return bool(self.server_hello and self.server_hello.version == 0x0304)


def is_tls_connection(conn: Connection) -> bool:
    return looks_like_tls(conn.to_server.data) and conn.to_server.data[0] == CT_HANDSHAKE


def analyze_tls(conn: Connection, keylog: KeyLog) -> TlsSession:
    session = TlsSession(conn)
    client_records = parse_records(conn.to_server.data)
    server_records = parse_records(conn.to_client.data)

    for msg_type, body, offset in _plain_handshake(client_records):
        if msg_type == HS_CLIENT_HELLO and session.client_hello is None:
            try:
                session.client_hello = parse_client_hello(body)
                session.client_hello_frame = conn.to_server.frame_at(offset)
            except Malformed:
                pass
    for msg_type, body, offset in _plain_handshake(server_records):
        frame = conn.to_client.frame_at(offset)
        try:
            if msg_type == HS_SERVER_HELLO and session.server_hello is None:
                session.server_hello = parse_server_hello(body)
                session.server_hello_frame = frame
            elif msg_type == HS_CERTIFICATE and session.server_hello is not None:
                session.certificates = parse_certificates(body, tls13=False)
                session.certificate_frame = frame
            elif msg_type == HS_SERVER_KEY_EXCHANGE and session.server_hello is not None:
                kx = suite_info(session.server_hello.suite).kx
                session.server_key_exchange = parse_server_key_exchange(body, kx)
                session.ske_frame = frame
        except Malformed:
            continue

    if session.client_hello is None or session.server_hello is None:
        session.decrypt_status = "unsupported"
        return session
    _explicit_nonce_check(session, client_records, server_records)
    if not keylog:
        return session
    try:
        if session.tls13:
            _decrypt_tls13(session, keylog, client_records, server_records)
        else:
            _decrypt_tls12(session, keylog, client_records, server_records)
    except (InvalidTag, ValueError, Malformed):
        session.decrypt_status = "failed"
    return session


def _explicit_nonce_check(
    session: TlsSession, client_records: list[TlsRecord], server_records: list[TlsRecord]
) -> None:
    """TLS 1.2 AES-GCM carries an 8-byte explicit nonce per record; a repeat under the same
    connection key is a nonce reuse visible without any key material."""
    assert session.server_hello is not None
    suite = suite_info(session.server_hello.suite)
    if session.tls13 or suite.cipher != "AES-GCM":
        return
    conn = session.connection
    for direction, records, half in (
        ("client", client_records, conn.to_server),
        ("server", server_records, conn.to_client),
    ):
        encrypted = False
        seen: set[bytes] = set()
        for record in records:
            if record.content_type == CT_CCS:
                encrypted = True
                seen = set()  # new keys after (re)negotiation
                continue
            if not encrypted or len(record.body) < 8 + 16:
                continue
            explicit = record.body[:8]
            if explicit in seen:
                session.explicit_nonce_repeats.append((direction, half.frame_at(record.offset)))
            seen.add(explicit)


def _plain_handshake(records: list[TlsRecord]) -> list[tuple[int, bytes, int]]:
    """Handshake messages sent in cleartext (before CCS / first encrypted record).

    Each message is attributed to the stream offset of the record in which it starts.
    """
    blob = bytearray()
    starts: list[int] = []
    offsets: list[int] = []
    for record in records:
        if record.content_type == CT_HANDSHAKE:
            starts.append(len(blob))
            offsets.append(record.offset)
            blob.extend(record.body)
        elif record.content_type in (CT_CCS, CT_APPDATA):
            break
    results: list[tuple[int, bytes, int]] = []
    position = 0
    for msg_type, body in iter_handshake_messages(bytes(blob)):
        index = max(0, bisect.bisect_right(starts, position) - 1)
        results.append((msg_type, body, offsets[index] if offsets else 0))
        position += 4 + len(body)
    return results


def _hash_for(suite_hash: str) -> tuple[hashes.HashAlgorithm, str]:
    return (hashes.SHA384(), "sha384") if suite_hash == "SHA384" else (hashes.SHA256(), "sha256")


def _prf(secret: bytes, label: bytes, seed: bytes, length: int, digest: str) -> bytes:
    full_seed = label + seed
    output = bytearray()
    a = full_seed
    while len(output) < length:
        a = hmac.new(secret, a, digest).digest()
        output.extend(hmac.new(secret, a + full_seed, digest).digest())
    return bytes(output[:length])


def _hkdf_label(secret: bytes, label: str, length: int, algorithm: hashes.HashAlgorithm) -> bytes:
    full = b"tls13 " + label.encode()
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + b"\x00"
    return HKDFExpand(algorithm=algorithm, length=length, info=info).derive(secret)


class _Plain:
    def __init__(self, source: HalfStream) -> None:
        self.source = source
        self.stream = HalfStream()

    def add(self, record: TlsRecord, data: bytes) -> None:
        self.stream.offsets.append(len(self.stream.data))
        self.stream.frames.append(self.source.frame_at(record.offset))
        self.stream.times.append(self.source.time_at(record.offset))
        self.stream.data.extend(data)


def _decrypt_tls12(
    session: TlsSession,
    keylog: KeyLog,
    client_records: list[TlsRecord],
    server_records: list[TlsRecord],
) -> None:
    hello_c, hello_s = session.client_hello, session.server_hello
    assert hello_c is not None and hello_s is not None
    suite = suite_info(hello_s.suite)
    master = keylog.get("CLIENT_RANDOM", hello_c.random)
    if master is None:
        session.decrypt_status = "key_missing"
        return
    if suite.cipher not in ("AES-GCM", "CHACHA20"):
        session.decrypt_status = "unsupported"
        return
    _, digest = _hash_for(suite.hash)
    iv_len = 4 if suite.cipher == "AES-GCM" else 12
    block = _prf(
        master, b"key expansion", hello_s.random + hello_c.random, 2 * suite.key_len + 2 * iv_len,
        digest,
    )
    keys = {
        "client": (block[: suite.key_len], block[2 * suite.key_len : 2 * suite.key_len + iv_len]),
        "server": (
            block[suite.key_len : 2 * suite.key_len],
            block[2 * suite.key_len + iv_len : 2 * suite.key_len + 2 * iv_len],
        ),
    }
    conn = session.connection
    outputs = {}
    for side, records, half in (
        ("client", client_records, conn.to_server),
        ("server", server_records, conn.to_client),
    ):
        key, iv = keys[side]
        cipher = AESGCM(key) if suite.cipher == "AES-GCM" else ChaCha20Poly1305(key)
        plain = _Plain(half)
        encrypted = False
        seq = 0
        for record in records:
            if record.content_type == CT_CCS:
                encrypted = True
                continue
            if not encrypted:
                continue
            body = record.body
            if suite.cipher == "AES-GCM":
                nonce, ciphertext = iv + body[:8], body[8:]
            else:
                nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, "big"), strict=True))
                ciphertext = body
            aad = (
                seq.to_bytes(8, "big")
                + bytes([record.content_type])
                + record.version.to_bytes(2, "big")
                + (len(ciphertext) - 16).to_bytes(2, "big")
            )
            data = cipher.decrypt(nonce, ciphertext, aad)
            seq += 1
            if record.content_type == CT_APPDATA:
                plain.add(record, data)
        outputs[side] = plain.stream
    session.plaintext_to_server = outputs["client"]
    session.plaintext_to_client = outputs["server"]
    session.decrypt_status = "decrypted"


def _decrypt_tls13(
    session: TlsSession,
    keylog: KeyLog,
    client_records: list[TlsRecord],
    server_records: list[TlsRecord],
) -> None:
    hello_c, hello_s = session.client_hello, session.server_hello
    assert hello_c is not None and hello_s is not None
    suite = suite_info(hello_s.suite)
    algorithm, _ = _hash_for(suite.hash)
    raw_version = hello_s.selected_version or 0
    # TLS 1.3 drafts before -25 authenticated no additional data.
    empty_aad = raw_version >> 8 == 0x7F and (raw_version & 0xFF) < 25
    conn = session.connection
    outputs = {}
    for side, records, half in (
        ("CLIENT", client_records, conn.to_server),
        ("SERVER", server_records, conn.to_client),
    ):
        stages = []
        for label in (f"{side}_HANDSHAKE_TRAFFIC_SECRET", f"{side}_TRAFFIC_SECRET_0"):
            secret = keylog.get(label, hello_c.random)
            if secret is None:
                session.decrypt_status = "key_missing"
                return
            key = _hkdf_label(secret, "key", suite.key_len, algorithm)
            iv = _hkdf_label(secret, "iv", 12, algorithm)
            cipher = AESGCM(key) if suite.cipher == "AES-GCM" else ChaCha20Poly1305(key)
            stages.append((cipher, iv))
        plain = _Plain(half)
        stage = 0
        seq = 0
        for record in records:
            if record.content_type != CT_APPDATA:
                continue
            data = None
            while data is None:
                cipher, iv = stages[stage]
                nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, "big"), strict=True))
                try:
                    data = cipher.decrypt(
                        nonce, record.body, b"" if empty_aad else record.header
                    )
                except InvalidTag:
                    if stage + 1 >= len(stages):
                        raise
                    stage += 1
                    seq = 0
            seq += 1
            inner = data.rstrip(b"\x00")
            if not inner:
                continue
            content_type, content = inner[-1], inner[:-1]
            if content_type == CT_APPDATA:
                plain.add(record, content)
            elif content_type == CT_HANDSHAKE and side == "SERVER":
                for msg_type, body in iter_handshake_messages(content):
                    if msg_type == HS_CERTIFICATE and not session.certificates:
                        try:
                            session.certificates = parse_certificates(body, tls13=True)
                            session.certificate_frame = half.frame_at(record.offset)
                        except Malformed:
                            pass
        outputs[side] = plain.stream
    session.plaintext_to_server = outputs["CLIENT"]
    session.plaintext_to_client = outputs["SERVER"]
    session.decrypt_status = "decrypted"


def public_digest(value: bytes) -> str:
    """Digest for public protocol values (certificates). Never used for secrets."""
    return "sha256:" + hashlib.sha256(value).hexdigest()
