"""Protocol-agnostic scan of cleartext streams for exposed secrets, credentials and tokens.

Applies to any TCP stream that is not TLS/SSH (FTP, SMTP, POP3, IMAP, Telnet, Redis,
PostgreSQL, HTTP, custom protocols). Secret values are fingerprinted and dropped immediately.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass

from ..evidence import Fingerprinter
from .observations import Context, KeyMaterial, ObservationSet
from .reassembly import Connection, HalfStream

PEM_PRIVATE = re.compile(rb"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")
JWT = re.compile(rb"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*")
AUTH_HEADER = re.compile(rb"(?im)^authorization:\s*(basic|bearer|digest)\s+([^\r\n]+)")
LINE_CMDS = {
    b"PASS": "FTP_OR_POP3_PASS_COMMAND",
    b"AUTH PLAIN": "SASL_PLAIN_CLEARTEXT",
}
IMAP_LOGIN = re.compile(rb"(?im)^[A-Za-z0-9.]+ LOGIN \S+ \S+")
AWS_KEY_ID = re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
REDIS_AUTH = re.compile(rb"\*[23]\r\n\$4\r\nAUTH\r\n", re.IGNORECASE)
MAX_SCAN = 4 * 1024 * 1024


@dataclass(frozen=True)
class Credential:
    ctx: Context
    protocol: str
    kind: str
    value_fp: str


@dataclass(frozen=True)
class TokenObservation:
    ctx: Context
    algorithm: str
    transport: str
    value_fp: str


def _b64url(text: bytes) -> bytes | None:
    try:
        return base64.urlsafe_b64decode(text + b"=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        return None


def _ctx(conn: Connection, half: HalfStream, offset: int, transport: str, path: str) -> Context:
    return Context(
        file=conn.file, flow=conn.flow, server=f"{conn.server[0]}:{conn.server[1]}",
        transport=transport, frame=half.frame_at(offset), ts=half.time_at(offset), path=path,
    )


def scan_stream(
    conn: Connection,
    to_server: HalfStream,
    to_client: HalfStream,
    protocol: str,
    transport: str,
    fp: Fingerprinter,
    out: ObservationSet,
) -> None:
    for half, direction in ((to_server, "c2s"), (to_client, "s2c")):
        data = bytes(half.data[:MAX_SCAN])
        if not data:
            continue
        for match in PEM_PRIVATE.finditer(data):
            out.key_material.append(KeyMaterial(
                _ctx(conn, half, match.start(), transport, f"<{protocol}>"), "<pem>",
                "pem_private", 0, fp.fingerprint("key", data[match.start(): match.start() + 4096]),
            ))
        for match in JWT.finditer(data):
            header = _b64url(match.group(0).split(b".", 1)[0])
            try:
                alg = str(json.loads(header or b"{}").get("alg", "unknown"))[:20]
            except (ValueError, AttributeError):
                continue
            ctx = _ctx(conn, half, match.start(), transport, f"<{protocol}>")
            out.tokens.append(TokenObservation(ctx, alg, transport,
                                               fp.fingerprint("key", match.group(0))))
        if transport != "cleartext":
            continue
        for match in AUTH_HEADER.finditer(data):
            kind = f"HTTP_{match.group(1).decode().upper()}_AUTH_CLEARTEXT"
            out.credentials.append(Credential(
                _ctx(conn, half, match.start(), transport, f"<{protocol}>"), protocol, kind,
                fp.fingerprint("source", match.group(2).strip()),
            ))
        for match in AWS_KEY_ID.finditer(data):
            out.credentials.append(Credential(
                _ctx(conn, half, match.start(), transport, f"<{protocol}>"), protocol,
                "CLOUD_ACCESS_KEY_ID_CLEARTEXT", fp.fingerprint("source", match.group(0)),
            ))
        if direction != "c2s":
            continue
        _line_credentials(conn, half, data, protocol, transport, fp, out)
    _server_requested_cleartext(conn, to_server, to_client, protocol, transport, fp, out)


def _line_credentials(conn, half, data, protocol, transport, fp, out) -> None:
    offset = 0
    for line in data.split(b"\n")[:20000]:
        stripped = line.strip(b"\r")
        upper = stripped.upper()
        for command, kind in LINE_CMDS.items():
            if upper.startswith(command + b" ") and len(stripped) > len(command) + 1:
                value = stripped[len(command) + 1 :]
                out.credentials.append(Credential(
                    _ctx(conn, half, offset, transport, f"<{protocol}>"), protocol, kind,
                    fp.fingerprint("source", value),
                ))
        if IMAP_LOGIN.match(stripped):
            out.credentials.append(Credential(
                _ctx(conn, half, offset, transport, f"<{protocol}>"), protocol,
                "IMAP_LOGIN_CLEARTEXT", fp.fingerprint("source", stripped),
            ))
        offset += len(line) + 1
    for match in REDIS_AUTH.finditer(data):
        out.credentials.append(Credential(
            _ctx(conn, half, match.start(), transport, f"<{protocol}>"), protocol,
            "REDIS_AUTH_CLEARTEXT", fp.fingerprint("source", data[match.start(): match.end() + 64]),
        ))


def _server_requested_cleartext(conn, to_server, to_client, protocol, transport, fp, out) -> None:
    """PostgreSQL AuthenticationCleartextPassword ('R', len 8, code 3) and Telnet password
    prompts mean the password itself crosses the wire unprotected."""
    if transport != "cleartext":
        return
    server = bytes(to_client.data[:65536])
    index = server.find(b"R\x00\x00\x00\x08\x00\x00\x00\x03")
    if index >= 0 and to_server.data:
        client = bytes(to_server.data[:65536])
        answer = client.find(b"p\x00\x00")
        if answer >= 0:
            out.credentials.append(Credential(
                _ctx(conn, to_server, answer, transport, "<postgresql>"), "postgresql",
                "POSTGRES_CLEARTEXT_PASSWORD_AUTH",
                fp.fingerprint("source", client[answer: answer + 64]),
            ))
    prompt = re.search(rb"(?i)\bpassword:", server)
    if protocol == "telnet" and prompt and to_server.data:
        out.credentials.append(Credential(
            _ctx(conn, to_client, prompt.start(), transport, "<telnet>"), "telnet",
            "TELNET_PASSWORD_PROMPT_CLEARTEXT",
            fp.fingerprint("source", bytes(to_server.data[:256])),
        ))
    switch = server.find(b"\xfemysql_clear_password\x00")
    if switch >= 0 and to_server.data:
        out.credentials.append(Credential(
            _ctx(conn, to_client, switch, transport, "<mysql>"), "mysql",
            "MYSQL_CLEAR_PASSWORD_PLUGIN", fp.fingerprint("source", bytes(to_server.data[:512])),
        ))
    client = bytes(to_server.data[:65536])
    mqtt = _mqtt_connect_with_password(client)
    if mqtt is not None:
        out.credentials.append(Credential(
            _ctx(conn, to_server, 0, transport, "<mqtt>"), "mqtt",
            "MQTT_CONNECT_PASSWORD_CLEARTEXT", fp.fingerprint("source", mqtt),
        ))
    for offset, password in _ldap_simple_binds(client):
        out.credentials.append(Credential(
            _ctx(conn, to_server, offset, transport, "<ldap>"), "ldap",
            "LDAP_SIMPLE_BIND_CLEARTEXT", fp.fingerprint("source", password),
        ))


def _mqtt_connect_with_password(data: bytes) -> bytes | None:
    """MQTT CONNECT (any version) whose connect flags announce a password field."""
    if not data.startswith(b"\x10"):
        return None
    pos, length, shift = 1, 0, 0
    while pos < min(len(data), 5):
        byte = data[pos]
        length |= (byte & 0x7F) << shift
        pos += 1
        shift += 7
        if not byte & 0x80:
            break
    for name in (b"\x00\x04MQTT", b"\x00\x06MQIsdp"):
        if data[pos : pos + len(name)] == name:
            flags_at = pos + len(name) + 1
            if flags_at < len(data) and data[flags_at] & 0x40:
                return data[: min(len(data), pos + length)]
    return None


def _ber_len(data: bytes, pos: int) -> tuple[int, int] | None:
    if pos >= len(data):
        return None
    first = data[pos]
    if first < 0x80:
        return first, pos + 1
    count = first & 0x7F
    if count == 0 or count > 2 or pos + 1 + count > len(data):
        return None
    return int.from_bytes(data[pos + 1 : pos + 1 + count], "big"), pos + 1 + count


def _ldap_simple_binds(data: bytes) -> list[tuple[int, bytes]]:
    """LDAP BindRequest ([APPLICATION 0]) with a non-empty simple ([0]) password."""
    found: list[tuple[int, bytes]] = []
    pos = 0
    while len(found) < 50:
        pos = data.find(b"\x60", pos)
        if pos < 0:
            return found
        start = pos
        pos += 1
        header = _ber_len(data, pos)
        if header is None:
            continue
        cursor = header[1]
        if data[cursor : cursor + 3] not in (b"\x02\x01\x02", b"\x02\x01\x03"):
            continue
        cursor += 3
        if data[cursor : cursor + 1] != b"\x04":
            continue
        name = _ber_len(data, cursor + 1)
        if name is None:
            continue
        cursor = name[1] + name[0]
        if data[cursor : cursor + 1] != b"\x80":
            continue
        secret = _ber_len(data, cursor + 1)
        if secret is None or secret[0] == 0 or secret[1] + secret[0] > len(data):
            continue
        found.append((start, data[secret[1] : secret[1] + secret[0]]))
    return found
