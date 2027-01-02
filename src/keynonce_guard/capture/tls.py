"""Bounds-checked TLS record/handshake dissector (metadata only, no key material retained)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

CT_CCS = 20
CT_ALERT = 21
CT_HANDSHAKE = 22
CT_APPDATA = 23

HS_CLIENT_HELLO = 1
HS_SERVER_HELLO = 2
HS_NEW_SESSION_TICKET = 4
HS_ENCRYPTED_EXTENSIONS = 8
HS_CERTIFICATE = 11
HS_SERVER_KEY_EXCHANGE = 12
HS_CLIENT_KEY_EXCHANGE = 16
HS_FINISHED = 20

EXT_SNI = 0
EXT_SUPPORTED_VERSIONS = 43
EXT_KEY_SHARE = 51
EXT_RENEGOTIATION_INFO = 0xFF01

VERSION_NAMES = {
    0x0300: "SSLv3",
    0x0301: "TLS1.0",
    0x0302: "TLS1.1",
    0x0303: "TLS1.2",
    0x0304: "TLS1.3",
}


@dataclass(frozen=True)
class CipherSuite:
    code: int
    name: str
    kx: str  # RSA, DHE, ECDHE, ANON, TLS13
    cipher: str  # NULL, RC4, 3DES, DES, AES-CBC, AES-GCM, CHACHA20
    hash: str = "SHA256"
    export: bool = False
    key_len: int = 16


def _suite(code: int, name: str) -> CipherSuite:
    """What a registered name says about key exchange, cipher and hash."""
    kx, _, rest = name.partition("_WITH_")
    if not rest:  # TLS 1.3 names no key exchange; GM/T 0024 names have no WITH
        kx, rest = ("TLS13", name) if name.startswith("TLS_") else name.split("_", 1)
    kind = "PSK"
    for start, value in KEY_EXCHANGES:
        if kx.startswith(start) and "PSK" not in kx:
            kind = value
            break
    cipher = next((value for mark, value in CIPHERS if mark in rest), "UNKNOWN")
    if code in (0xCC13, 0xCC14, 0xCC15):  # the draft before RFC 7905, with another nonce
        cipher = "CHACHA20-DRAFT"
    digest = next((value for mark, value in (("SHA384", "SHA384"), ("SHA256", "SHA256"),
                                            ("MD5", "MD5"), ("SM3", "SM3"), ("SHA", "SHA1"))
                   if mark in rest.rsplit("_", 1)[-1]), "SHA256")
    return CipherSuite(code, name, kind, cipher, digest, "EXPORT" in kx,
                       32 if "256_" in rest.split("SHA")[0] or cipher == "CHACHA20" else 16)


KEY_EXCHANGES = (
    ("TLS13", "TLS13"), ("TLS_NULL", "NULL"), ("TLS_DHE_", "DHE"), ("TLS_ECDHE_", "ECDHE"),
    ("TLS_DH_anon", "ANON"), ("TLS_ECDH_anon", "ANON"), ("TLS_DH_", "DH"), ("TLS_ECDH_", "ECDH"),
    ("TLS_RSA", "RSA"), ("SSL_RSA_FIPS", "RSA"), ("TLS_KRB5", "KRB5"), ("ECDHE", "SM2-DHE"),
    ("ECC", "SM2"), ("RSA", "RSA"), ("", "OTHER"))
CIPHERS = (
    ("NULL", "NULL"), ("RC4", "RC4"), ("RC2", "RC2"), ("3DES", "3DES"), ("DES40", "DES"),
    ("DES_CBC", "DES"), ("IDEA", "IDEA"), ("AES_128_GCM", "AES-GCM"),
    ("AES_256_GCM", "AES-GCM"), ("GCM", "GCM"), ("CCM", "CCM"), ("AES_128_CBC", "AES-CBC"), ("AES_256_CBC", "AES-CBC"), ("CHACHA20", "CHACHA20"),
    ("CAMELLIA", "CAMELLIA-CBC"), ("ARIA", "ARIA-CBC"), ("SEED", "SEED"), ("SM4", "SM4"),
    ("SM1", "SM1"), ("TLS_SHA", "NULL"))  # the last: RFC 9150, integrity without encryption
SUITES: dict[int, CipherSuite] = {
    int(code, 16): _suite(int(code, 16), name)
    for code, name in (line.split() for line in (
        Path(__file__).resolve().parents[1] / "resources" / "tls_suites.txt"
    ).read_text("utf-8").splitlines() if not line.startswith("#"))}


def suite_info(code: int) -> CipherSuite:
    return SUITES.get(code, CipherSuite(code, f"0x{code:04X}", "UNKNOWN", "UNKNOWN"))


class Malformed(ValueError):
    pass


class Cursor:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise Malformed("truncated field")
        value = self.data[self.pos : self.pos + n]
        self.pos += n
        return value

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u24(self) -> int:
        return int.from_bytes(self.take(3), "big")

    def vec(self, length_bytes: int) -> bytes:
        return self.take(int.from_bytes(self.take(length_bytes), "big"))

    @property
    def remaining(self) -> int:
        return len(self.data) - self.pos


@dataclass(frozen=True)
class TlsRecord:
    offset: int
    content_type: int
    version: int
    body: bytes = field(repr=False)

    @property
    def header(self) -> bytes:
        return (
            bytes([self.content_type])
            + self.version.to_bytes(2, "big")
            + len(self.body).to_bytes(2, "big")
        )


def looks_like_tls(data: bytes | bytearray) -> bool:
    return len(data) >= 5 and data[0] in (20, 21, 22, 23) and data[1] == 3 and data[2] <= 4


def parse_records(data: bytes | bytearray, max_records: int = 100_000) -> list[TlsRecord]:
    records: list[TlsRecord] = []
    pos = 0
    while pos + 5 <= len(data) and len(records) < max_records:
        content_type, major = data[pos], data[pos + 1]
        if content_type not in (20, 21, 22, 23) or major != 3:
            break
        version = int.from_bytes(data[pos + 1 : pos + 3], "big")
        length = int.from_bytes(data[pos + 3 : pos + 5], "big")
        if length > 18432 or pos + 5 + length > len(data):
            break
        records.append(TlsRecord(pos, content_type, version, bytes(data[pos + 5 : pos + 5 + length])))
        pos += 5 + length
    return records


def iter_handshake_messages(blob: bytes) -> list[tuple[int, bytes]]:
    messages: list[tuple[int, bytes]] = []
    cursor = Cursor(blob)
    while cursor.remaining >= 4:
        msg_type = cursor.u8()
        length = cursor.u24()
        if length > cursor.remaining:
            break
        messages.append((msg_type, cursor.take(length)))
    return messages


@dataclass
class ClientHello:
    legacy_version: int
    random: bytes = field(repr=False)
    suites: list[int]
    supported_versions: list[int]
    key_share_groups: list[int]
    key_shares: list[tuple[int, bytes]] = field(default_factory=list, repr=False)
    sni: str | None = None
    extensions: frozenset[int] = frozenset()

    @property
    def offers_secure_renegotiation(self) -> bool:
        return 0x00FF in self.suites or EXT_RENEGOTIATION_INFO in self.extensions

    @property
    def max_version(self) -> int:
        real = [v for v in self.supported_versions if v in VERSION_NAMES]
        return max(real) if real else self.legacy_version


@dataclass
class ServerHello:
    legacy_version: int
    random: bytes = field(repr=False)
    suite: int
    selected_version: int | None
    key_share_group: int | None = None
    key_share_public: bytes | None = field(default=None, repr=False)
    extensions: frozenset[int] = frozenset()

    @property
    def version(self) -> int:
        selected = self.selected_version or self.legacy_version
        # TLS 1.3 drafts (0x7fNN) are normalized to TLS 1.3 for policy decisions.
        return 0x0304 if selected >> 8 == 0x7F else selected


def _extensions(cursor: Cursor) -> dict[int, bytes]:
    result: dict[int, bytes] = {}
    if cursor.remaining < 2:
        return result
    ext = Cursor(cursor.vec(2))
    while ext.remaining >= 4:
        ext_type = ext.u16()
        result[ext_type] = ext.vec(2)
    return result


def parse_client_hello(body: bytes) -> ClientHello:
    cursor = Cursor(body)
    legacy = cursor.u16()
    random = cursor.take(32)
    cursor.vec(1)
    suites_raw = cursor.vec(2)
    suites = [int.from_bytes(suites_raw[i : i + 2], "big") for i in range(0, len(suites_raw), 2)]
    cursor.vec(1)
    exts = _extensions(cursor)
    versions: list[int] = []
    if EXT_SUPPORTED_VERSIONS in exts:
        raw = Cursor(exts[EXT_SUPPORTED_VERSIONS]).vec(1)
        versions = [int.from_bytes(raw[i : i + 2], "big") for i in range(0, len(raw), 2)]
    groups: list[int] = []
    shared: list[tuple[int, bytes]] = []
    if EXT_KEY_SHARE in exts:
        shares = Cursor(Cursor(exts[EXT_KEY_SHARE]).vec(2))
        while shares.remaining >= 4:
            group = shares.u16()
            groups.append(group)
            shared.append((group, shares.vec(2)))
    sni = None
    if EXT_SNI in exts:
        try:
            names = Cursor(Cursor(exts[EXT_SNI]).vec(2))
            names.u8()
            sni = names.vec(2).decode("ascii", "replace")[:253]
        except Malformed:
            sni = None
    return ClientHello(legacy, random, suites, versions, groups, shared, sni, frozenset(exts))


def parse_server_hello(body: bytes) -> ServerHello:
    cursor = Cursor(body)
    legacy = cursor.u16()
    random = cursor.take(32)
    draft = legacy >> 8 == 0x7F and (legacy & 0xFF) < 22
    if not draft:  # TLS 1.3 drafts < 22 have no session id echo / compression byte
        cursor.vec(1)
    suite = cursor.u16()
    if not draft:
        cursor.u8()
    exts = _extensions(cursor)
    selected = legacy if draft else None
    if EXT_SUPPORTED_VERSIONS in exts and len(exts[EXT_SUPPORTED_VERSIONS]) == 2:
        selected = int.from_bytes(exts[EXT_SUPPORTED_VERSIONS], "big")
    group = public = None
    if EXT_KEY_SHARE in exts:
        share = Cursor(exts[EXT_KEY_SHARE])
        try:
            group = share.u16()
            public = share.vec(2)
        except Malformed:
            group = public = None
    return ServerHello(legacy, random, suite, selected, group, public, frozenset(exts))


def parse_certificates(body: bytes, tls13: bool) -> list[bytes]:
    cursor = Cursor(body)
    if tls13:
        cursor.vec(1)
    chain = Cursor(cursor.take(cursor.u24()))
    certs: list[bytes] = []
    while chain.remaining >= 3 and len(certs) < 10:
        certs.append(chain.take(chain.u24()))
        if tls13:
            chain.vec(2)
    return certs


@dataclass(frozen=True)
class ServerKeyExchange:
    kind: str  # DHE or ECDHE
    group: str
    prime_bits: int | None
    public: bytes = field(repr=False)


def parse_server_key_exchange(body: bytes, kx: str) -> ServerKeyExchange | None:
    cursor = Cursor(body)
    if kx == "ECDHE":
        if cursor.u8() != 3:
            return None
        curve = cursor.u16()
        return ServerKeyExchange("ECDHE", f"0x{curve:04X}", None, cursor.vec(1))
    if kx in ("DHE", "ANON"):
        prime = cursor.vec(2)
        cursor.vec(2)
        public = cursor.vec(2)
        return ServerKeyExchange("DHE", "ffdhe-custom", int.from_bytes(prime, "big").bit_length(),
                                 public)
    return None
