"""SSH banner and cleartext KEXINIT dissector (algorithm negotiation metadata only)."""

from __future__ import annotations

from dataclasses import dataclass, field

from .reassembly import Connection, HalfStream

MSG_KEXINIT = 20
NAME_LISTS = (
    "kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c", "comp_c2s", "comp_s2c",
)

WEAK_KEX = {
    "diffie-hellman-group1-sha1": "KEX_DH_GROUP1_1024_SHA1",
    "diffie-hellman-group-exchange-sha1": "KEX_DH_GEX_SHA1",
    "diffie-hellman-group14-sha1": "KEX_DH_SHA1",
    "rsa1024-sha1": "KEX_RSA1024_SHA1",
    "gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g==": "KEX_GSS_GROUP1_SHA1",
}
WEAK_HOSTKEY = {"ssh-dss": "HOSTKEY_DSA", "ssh-rsa": "HOSTKEY_RSA_SHA1_SIGNATURE"}
WEAK_CIPHER_PREFIX = ("arcfour", "3des-", "des-", "blowfish-", "cast128-", "none")
CBC_SUFFIX = "-cbc"
WEAK_MAC = {
    "hmac-md5": "MAC_HMAC_MD5",
    "hmac-md5-96": "MAC_HMAC_MD5_96",
    "hmac-sha1-96": "MAC_TRUNCATED_SHA1_96",
    "hmac-md5-etm@openssh.com": "MAC_HMAC_MD5",
    "hmac-md5-96-etm@openssh.com": "MAC_HMAC_MD5_96",
    "none": "MAC_NONE",
}
STRICT_KEX_SERVER = "kex-strict-s-v00@openssh.com"
STRICT_KEX_CLIENT = "kex-strict-c-v00@openssh.com"


@dataclass
class KexInit:
    lists: dict[str, list[str]]
    frame: int


@dataclass
class SshSession:
    connection: Connection
    client_banner: str | None = None
    server_banner: str | None = None
    server_banner_frame: int = 1
    client_kex: KexInit | None = None
    server_kex: KexInit | None = field(default=None)

    def negotiated(self, name: str) -> str | None:
        if not self.client_kex or not self.server_kex:
            return None
        server = set(self.server_kex.lists.get(name, []))
        return next((alg for alg in self.client_kex.lists.get(name, []) if alg in server), None)


def is_ssh_connection(conn: Connection) -> bool:
    return bytes(conn.to_client.data[:4]) == b"SSH-" or bytes(conn.to_server.data[:4]) == b"SSH-"


def _banner_and_rest(half: HalfStream) -> tuple[str | None, int, int]:
    data = bytes(half.data[:16384])
    pos = 0
    while pos < len(data):
        end = data.find(b"\n", pos)
        if end < 0:
            return None, 0, len(data)
        line = data[pos:end].rstrip(b"\r")
        if line.startswith(b"SSH-"):
            return line.decode("ascii", "replace")[:255], pos, end + 1
        pos = end + 1
    return None, 0, len(data)


def _kexinit(half: HalfStream, start: int) -> KexInit | None:
    data = half.data
    pos = start
    for _ in range(4):  # KEXINIT is the first binary packet; tolerate a few preceding ones
        if pos + 6 > len(data):
            return None
        length = int.from_bytes(data[pos : pos + 4], "big")
        padding = data[pos + 4]
        if length < 2 or length > 35000 or pos + 4 + length > len(data):
            return None
        payload = bytes(data[pos + 5 : pos + 4 + length - padding])
        if payload[:1] == bytes([MSG_KEXINIT]):
            return _parse_kexinit(payload, half.frame_at(pos))
        pos += 4 + length
    return None


def _parse_kexinit(payload: bytes, frame: int) -> KexInit | None:
    pos = 17  # msg id + 16-byte cookie
    lists: dict[str, list[str]] = {}
    for name in NAME_LISTS:
        if pos + 4 > len(payload):
            return None
        length = int.from_bytes(payload[pos : pos + 4], "big")
        pos += 4
        if pos + length > len(payload):
            return None
        raw = payload[pos : pos + length].decode("ascii", "replace")
        lists[name] = [item for item in raw.split(",") if item][:64]
        pos += length
    return KexInit(lists, frame)


def analyze_ssh(conn: Connection) -> SshSession:
    session = SshSession(conn)
    banner, _, rest = _banner_and_rest(conn.to_server)
    session.client_banner = banner
    if banner:
        session.client_kex = _kexinit(conn.to_server, rest)
    banner, offset, rest = _banner_and_rest(conn.to_client)
    session.server_banner = banner
    session.server_banner_frame = conn.to_client.frame_at(offset)
    if banner:
        session.server_kex = _kexinit(conn.to_client, rest)
    return session


def weak_reasons(alg: str, kind: str) -> str | None:
    if kind == "kex":
        return WEAK_KEX.get(alg)
    if kind == "hostkey":
        return WEAK_HOSTKEY.get(alg)
    if kind == "enc":
        if alg.startswith(WEAK_CIPHER_PREFIX):
            return f"CIPHER_{alg.split('-')[0].split('@')[0].upper()}"
        if alg.endswith(CBC_SUFFIX):
            return "CIPHER_CBC_MODE"
        return None
    if kind == "mac":
        return WEAK_MAC.get(alg)
    return None
