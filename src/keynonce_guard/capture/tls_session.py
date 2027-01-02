"""TLS session reconstruction and optional in-memory decryption with an NSS key log.

Key log secrets, derived traffic keys and decrypted plaintext stay inside this module's objects
for the duration of one scan. Nothing here is persisted; callers receive plaintext streams only to
run deterministic dissectors and must not store the bytes.
"""

from __future__ import annotations

import bisect
import hashlib
import hmac
from dataclasses import dataclass, field, replace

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
    HS_CLIENT_KEY_EXCHANGE,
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

MAX_UPGRADE_SEGMENTS = 5000
HS_SERVER_HELLO_V2 = 4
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
    client_public: bytes | None = field(default=None, repr=False)  # the client's ECDH/DH point
    client_public_frame: int | None = None
    decrypt_status: str = "no_keylog"  # no_keylog | decrypted | key_missing | failed | unsupported
    plaintext_to_server: HalfStream | None = field(default=None, repr=False)
    plaintext_to_client: HalfStream | None = field(default=None, repr=False)
    protocol: str = "TLS"
    sslv2_server: bool = False  # the server answered in SSLv2
    dtls_version: int | None = None
    unfinished: bool = False  # both ends are in the capture and neither ever turned encryption on
    # (direction, frame) of TLS 1.2 AES-GCM records whose explicit nonce repeats in-direction
    explicit_nonce_repeats: list[tuple[str, int]] = field(default_factory=list)

    @property
    def tls13(self) -> bool:
        return bool(self.server_hello and self.server_hello.version == 0x0304)


def _sslv2_message(data: bytes | bytearray, kind: int) -> bytes | None:
    """Body of a first SSLv2 record with a two-byte header (SSLv2 draft, RFC 5246 appendix E.2)."""
    if len(data) < 11 or not data[0] & 0x80 or data[2] != kind:
        return None
    size = (data[0] & 0x7F) << 8 | data[1]
    body = bytes(data[3 : 2 + size])
    lengths = body[2:8] if kind == HS_CLIENT_HELLO else body[4:10]
    version = body[:2] if kind == HS_CLIENT_HELLO else body[2:4]
    if version != b"\0\2" and (kind == HS_SERVER_HELLO_V2 or version[:1] != b"\3"):
        return None
    head = 8 if kind == HS_CLIENT_HELLO else 10
    total = head + sum(int.from_bytes(lengths[i : i + 2], "big") for i in (0, 2, 4))
    return body if len(lengths) == 6 and total == size - 1 else None


def _sslv2_client_hello(body: bytes) -> ClientHello:
    """The fields of an SSLv3/TLS offer that is wrapped in the SSLv2 format."""
    ciphers, session, challenge = (int.from_bytes(body[i : i + 2], "big") for i in (2, 4, 6))
    specs = body[8 : 8 + ciphers]
    start = 8 + ciphers + session
    suites = [int.from_bytes(specs[i + 1 : i + 3], "big")
              for i in range(0, len(specs) - 2, 3) if specs[i] == 0]
    return ClientHello(legacy_version=int.from_bytes(body[:2], "big"), suites=suites,
                       random=body[start : start + challenge][-32:].rjust(32, b"\0"),
                       supported_versions=[], key_share_groups=[])


def tls_roles(conn: Connection) -> Connection:
    """The connection seen from the TLS client. It is not always the end that opened the TCP
    connection: active FTPS and call-back tools have the TLS server connect to the client."""
    asked, answered = conn.to_client, conn.to_server
    if (asked.data[:1] == answered.data[:1] == bytes([CT_HANDSHAKE])
            and asked.data[5:6] == bytes([HS_CLIENT_HELLO])
            and answered.data[5:6] == bytes([HS_SERVER_HELLO])
            and _reads_as_hello(asked, 0, HS_CLIENT_HELLO)
            and _reads_as_hello(answered, 0, HS_SERVER_HELLO)):
        return _turned(conn)
    return conn


def _turned(conn: Connection) -> Connection:
    return replace(conn, client=conn.server, server=conn.client,
                   to_server=conn.to_client, to_client=conn.to_server)


def is_tls_connection(conn: Connection) -> bool:
    if _sslv2_message(conn.to_server.data, HS_CLIENT_HELLO) is not None:
        return (looks_like_tls(conn.to_client.data) or not conn.to_client.data
                or _sslv2_message(conn.to_client.data, HS_SERVER_HELLO_V2) is not None)
    if not conn.to_server.data:  # a mirror port that saw one direction only
        head = conn.to_client.data[:6]
        return (len(head) == 6 and looks_like_tls(head) and head[5] == HS_SERVER_HELLO
                and _reads_as_hello(conn.to_client, 0, HS_SERVER_HELLO))
    return looks_like_tls(conn.to_server.data) and conn.to_server.data[0] == CT_HANDSHAKE


def upgraded_to_tls(conn: Connection) -> tuple[Connection, int, int] | None:
    """The TLS part of a connection that starts in another protocol, and where it starts.

    Works for every upgrade (SMTP/IMAP/POP3/FTP/LDAP STARTTLS, PostgreSQL SSLRequest, MySQL, RDP,
    HTTP CONNECT) without a list of protocols: a ClientHello that starts a segment, and in the
    other direction a ServerHello that starts one. Either end may be the TLS client: a call-back
    tool first sends its program and then lets the target act as the client.
    """
    if _hello_offset(conn.to_server, HS_CLIENT_HELLO) is None:
        conn = _turned(conn)
    starts = [_hello_offset(half, kind) for half, kind in (
        (conn.to_server, HS_CLIENT_HELLO), (conn.to_client, HS_SERVER_HELLO))]
    if starts[0] is None or starts[1] is None:
        return None
    return replace(conn, to_server=conn.to_server.tail(starts[0]),
                   to_client=conn.to_client.tail(starts[1])), starts[0], starts[1]


def _hello_offset(half: HalfStream, kind: int) -> int | None:
    for start in half.offsets[:MAX_UPGRADE_SEGMENTS]:
        # PostgreSQL may send its "S" in the same segment; SQL Server puts the handshake in
        # PRELOGIN packets with a header of 8 bytes (MS-TDS 2.2.6.5)
        for at in (start, start + (8 if half.data[start : start + 1] == b"\x12" else 1)):
            head = bytes(half.data[at : at + 9])
            if len(head) == 9 and head[0] == CT_HANDSHAKE and head[1] == 3 and head[2] <= 4 \
                    and head[5] == kind and _reads_as_hello(half, at, kind):
                return at
    return None


def _reads_as_hello(half: HalfStream, at: int, kind: int) -> bool:
    parse = parse_client_hello if kind == HS_CLIENT_HELLO else parse_server_hello
    for msg_type, body, _ in _plain_handshake(parse_records(half.data[at:], max_records=20)):
        try:
            return msg_type == kind and bool(parse(body))
        except Malformed:
            return False
    return False


def analyze_tls(conn: Connection, keylog: KeyLog) -> TlsSession:
    session = TlsSession(conn)
    old_hello = _sslv2_message(conn.to_server.data, HS_CLIENT_HELLO)
    if old_hello is not None:
        session.client_hello = _sslv2_client_hello(old_hello)
        session.client_hello_frame = conn.to_server.frame_at(0)
        session.sslv2_server = _sslv2_message(
            conn.to_client.data, HS_SERVER_HELLO_V2) is not None
        session.server_hello_frame = conn.to_client.frame_at(0)
        conn = replace(conn, to_server=conn.to_server.tail(len(old_hello) + 3))
        session.connection = conn
    client_records = parse_records(conn.to_server.data)
    server_records = parse_records(conn.to_client.data)

    session.unfinished = bool(client_records) and not any(
        half.gaps or half.truncated for half in (conn.to_server, conn.to_client)) and not any(
        r.content_type in (CT_CCS, CT_APPDATA) for r in client_records + server_records)

    for msg_type, body, offset in _plain_handshake(client_records):
        if msg_type == HS_CLIENT_HELLO and session.client_hello is None:
            try:
                session.client_hello = parse_client_hello(body)
                session.client_hello_frame = conn.to_server.frame_at(offset)
            except Malformed:
                pass
        elif (msg_type == HS_CLIENT_KEY_EXCHANGE and session.client_public is None
                and body and body[0] == len(body) - 1):
            # TLS 1.2 ECDHE/DHE: the client's own public value, as one length-prefixed vector
            session.client_public = body[1:]
            session.client_public_frame = conn.to_server.frame_at(offset)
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
