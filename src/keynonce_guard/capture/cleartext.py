"""Protocol-agnostic scan of cleartext streams for exposed secrets, credentials and tokens.

Applies to any TCP stream that is not TLS/SSH (FTP, SMTP, POP3, IMAP, Telnet, Redis,
PostgreSQL, HTTP, custom protocols). Secret values are fingerprinted and dropped immediately.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, replace

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import load_der_private_key

from ..evidence import Fingerprinter
from .keyexchange import snmp_community
from .observations import Context, KeyMaterial, ObservationSet
from .reader import LinkMessage, UdpDatagram
from .reassembly import Connection, HalfStream
from .values import is_attack, is_placeholder

PEM_PRIVATE = re.compile(rb"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")
JWT = re.compile(rb"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*")
AUTH_HEADER = re.compile(rb"(?im)^(?:proxy-)?authorization:\s*(basic|bearer|digest)[ \t]+([^\r\n]+)")
LINE_CMDS = {
    b"PASS": "FTP_OR_POP3_PASS_COMMAND",
    b"AUTH PLAIN": "SASL_PLAIN_CLEARTEXT",
    b"AUTHINFO PASS": "NNTP_PASSWORD_CLEARTEXT",
}
# The mechanism is named on one line and the base64 value follows on the next ones (RFC 4954,
# RFC 3501, RFC 5034): user then password for LOGIN, one value for PLAIN.
SASL_START = re.compile(rb"(?i)^(?:\S+ AUTHENTICATE|AUTH) (PLAIN|LOGIN)(?: (\S+))?$")
BASE64_LINE = re.compile(rb"^[A-Za-z0-9+/]{2,}={0,2}$")
IRC_SECRET = re.compile(
    rb"(?i)^(?:PRIVMSG )?NICKSERV :?IDENTIFY +(\S.*)$|^OPER \S+ (\S+)$")
XMPP_PLAIN = re.compile(rb"<auth [^>]*mechanism=['\"]PLAIN['\"][^>]*>([A-Za-z0-9+/=]{4,})</auth>")
ANONYMOUS_FTP = (b"ANONYMOUS", b"FTP")  # RFC 1635: the password is a greeting, not a secret
TELNET_NEGOTIATION = re.compile(rb"^(?:\xff[\xfb-\xfe].)+", re.DOTALL)
# RFC 3501, 6.2.3: a tag, the word, and two strings; a string is bare, quoted or a counted literal.
IMAP_LOGIN = re.compile(
    rb'(?i)^([A-Za-z0-9.$_-]+) LOGIN (?:\{\d+\+?\}|(?:"[^"]*"|[^\s"]+) (?:"[^"]*"|\S+))\s*$')
AWS_KEY_ID = re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
REDIS_AUTH = re.compile(rb"\*[23]\r\n\$4\r\nAUTH\r\n", re.IGNORECASE)
MAX_SCAN = 4 * 1024 * 1024


@dataclass(frozen=True)
class Credential:
    ctx: Context
    protocol: str
    kind: str
    value_fp: str
    refused: bool = False  # the server's answer says that this password is wrong
    answered: bool = True  # the capture holds the server's answer to this login
    attack: bool = False  # the user name or the password is an attack string, not an account
    nameless: bool = False  # the capture never shows which account the password belongs to


@dataclass(frozen=True)
class TokenObservation:
    ctx: Context
    algorithm: str
    transport: str
    value_fp: str
    names_somebody: bool = True
    refused: bool = False  # the server answered 401 or 403 to the request that carried it
    answered: bool = True


# Claims that tie a token to an account or a permission (RFC 7519, RFC 9068, OpenID Connect).
IDENTITY = re.compile(r"sub|user|uid|mail|login|account|role|scope|scp|group|perm|admin|client_?id|"
                      r"azp|upn|oid|^name$|^id$|member|tenant", re.IGNORECASE)


def _names_somebody(token: bytes, before: bytes) -> bool:
    """A token a client presents grants something. One that a server hands out may only count
    visits, so its claims have to name an account or a right; unreadable claims count as if."""
    if re.search(rb"(?i)authorization:[^\n]*$", before):
        return True
    try:
        claims = json.loads(_b64url(token.split(b".")[1]) or b"")
    except (ValueError, IndexError):
        return True
    return not isinstance(claims, dict) or any(IDENTITY.search(str(name)) for name in claims)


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


def _keys_and_tokens(data: bytes, where: Callable[[int], Context], transport: str,
                     fp: Fingerprinter, out: ObservationSet,
                     answers: HalfStream | None = None) -> None:
    for match in PEM_PRIVATE.finditer(data):
        if not _holds_a_key(data[match.end() : match.end() + 4096]):
            continue
        usable = _decodes(data[match.start() : match.start() + 16384])
        out.key_material.append(KeyMaterial(
            where(match.start()), "<pem>",
            "pem_private" if usable else "pem_unreadable", 0, fp.fingerprint("key", data[match.start(): match.start() + 4096]),
        ))
    for match in JWT.finditer(data):
        header = _b64url(match.group(0).split(b".", 1)[0])
        try:
            fields = json.loads(header or b"{}")
            alg = str(fields.get("alg", "unknown"))[:20]
            if fields.get("typ") == "dppCon":
                continue  # Wi-Fi Easy Connect: a signed public key, made to be shown
        except (ValueError, AttributeError):
            continue
        ctx = where(match.start())
        out.tokens.append(TokenObservation(
            ctx, alg, transport, fp.fingerprint("key", match.group(0)),
            _names_somebody(match.group(0), data[max(0, match.start() - 200):match.start()]),
            **(_token_answer(ctx.frame, answers) if answers else {})))


def scan_unpacked(body: bytes, ctx: Context, fp: Fingerprinter, out: ObservationSet) -> None:
    """A compressed body, which scan_stream saw only as gzip."""
    _keys_and_tokens(body, lambda _: ctx, ctx.transport, fp, out)


def scan_stream(
    conn: Connection,
    to_server: HalfStream,
    to_client: HalfStream,
    protocol: str,
    transport: str,
    fp: Fingerprinter,
    out: ObservationSet,
) -> None:
    first = len(out.credentials)
    for half, direction in ((to_server, "c2s"), (to_client, "s2c")):
        data = bytes(half.data[:MAX_SCAN])
        if not data:
            continue
        _keys_and_tokens(
            data, lambda at, half=half: _ctx(conn, half, at, transport, f"<{protocol}>"), transport,
            fp, out, to_client if direction == "c2s" else None)
        if transport != "cleartext":
            continue
        for match in AUTH_HEADER.finditer(data):
            if not _is_credential(match.group(1).lower(), match.group(2).strip()):
                continue
            kind = f"HTTP_{match.group(1).decode().upper()}_AUTH_CLEARTEXT"
            pair = _basic_pair(match.group(2).strip()) if kind.startswith("HTTP_BASIC") else None
            out.credentials.append(Credential(
                _ctx(conn, half, match.start(), transport, f"<{protocol}>"), protocol, kind,
                fp.fingerprint("source", match.group(2).strip()), attack=is_attack(pair or b""),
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
    out.credentials[first:] = [_judged(c, to_client)
                               for c in out.credentials[first:]
                               if not _open_to_all(c, to_client)]


def _holds_a_key(after_header: bytes) -> bool:
    """Base64 follows. Program code that reads or writes PEM holds the header line alone."""
    body = after_header.split(b"-----END", 1)[0]
    return re.search(rb"[A-Za-z0-9+/]{40}", re.sub(rb"\\[rn]|\s", b"", body)) is not None


def _decodes(text: bytes) -> bool:
    """Whether the block between the PEM lines can be a key: an example or a damaged copy cannot."""
    found = re.match(rb"-----BEGIN ([A-Z ]*)PRIVATE KEY-----(.*?)-----END", text, re.DOTALL)
    if not found:  # cut off by the end of the capture
        return True
    body = re.sub(rb"\\[rnt]|\s", b"", found[2])
    if b"Proc-Type" in body or found[1] not in (b"", b"RSA ", b"EC "):
        return True
    try:
        load_der_private_key(base64.b64decode(body + b"=" * (-len(body) % 4)), None)
    except (binascii.Error, ValueError):
        return False
    except (TypeError, UnsupportedAlgorithm):
        pass
    return True


def _token_answer(frame: int, answers: HalfStream) -> dict[str, bool]:
    said = _said_after(frame, answers, 64)
    status = re.match(rb"HTTP/1\.[01] (\d{3})", said)
    return {"refused": bool(status) and status[1] in (b"401", b"403"), "answered": bool(said)}


def _said_after(frame: int, answers: HalfStream, size: int) -> bytes:
    index = bisect.bisect_right(answers.frames, frame)
    start = answers.offsets[index] if index < len(answers.frames) else len(answers.data)
    return bytes(answers.data[start : start + size])


def _is_credential(scheme: bytes, value: bytes) -> bool:
    if scheme == b"basic":  # RFC 7617: base64 of "user:password"; "Og==" is ":" alone
        pair = _basic_pair(value)
        return pair is not None and b":" in pair and pair != b":"
    if scheme == b"bearer":  # attack strings such as ${jndi:...} travel in this header too
        return b"${" not in value and not is_placeholder(value)
    return True


def _basic_pair(value: bytes) -> bytes | None:
    if not re.fullmatch(rb"[A-Za-z0-9+/_\-]+=*", value):
        return None
    return _b64url(value.rstrip(b"=").replace(b"+", b"-").replace(b"/", b"_"))


# The first answer after the password, by how the password was sent (RFC 959, 1939, 2812, 3501,
# 4422, 4511, 4954, 7235, 1928; MQTT 3.1.1 and 5; the protocol manuals of the databases).
REFUSALS = {
    "FTP_OR_POP3_PASS_COMMAND": rb"(?m)\A(?:(?:220|331)[^\n]*\n)*(?:5\d\d[ -]|-ERR|(?:@\S+ )?(?:\S+ 464 |ERROR ))",
    "SASL_": rb"\A(?:334[^\n]*\n|\+[ \r][^\n]*\n)*(?:5\d\d[ -]|-ERR|[A-Za-z0-9.]+ (?:NO|BAD)\b)",
    "IMAP_LOGIN": rb"(?m)\A(?:\*[^\n]*\n)*[A-Za-z0-9.]+ (?:NO|BAD)\b",
    "HTTP_": rb"\A(?:HTTP/1\.[01] 100[^\n]*\n\s*)?HTTP/1\.[01] 40[17]\b",
    "MQTT_": rb"\A\x20[\x02-\x7f].[^\x00]",
    "LDAP_": rb"(?s)\A\x30.{1,12}?\x61.{1,3}\x0a\x01\x31",
    "SOCKS5_": rb"\A(?:\x05\x02)?\x01[^\x00]",
    "POSTGRES_": rb"(?s)\AE.{4,60}28P01",
    "MSSQL_": rb"(?s)\A.{8,40}\xaa.{2}\x18\x48\x00\x00",
    "MYSQL_": rb"(?s)\A.{4}\xff\x15\x04",
    "REDIS_": rb"\A-(?:WRONGPASS|ERR invalid password)",
}


TELNET_REFUSAL = re.compile(rb"(?i)(?:login|password)(?: is)? (?:incorrect|invalid|failed)|access denied|"
                            rb"(?:authenticat(?:ion|e)|authori[sz]ation) (?:failed|failure)|password error|"
                            rb"(?:bad|wrong|invalid|incorrect) (?:password|login)")
TELNET_LOGIN = re.compile(rb"(?i)(?<!last )\b(?:log ?in|user ?name|user|account) ?:")
TELNET_ASKS_AGAIN = re.compile(rb"(?i)[^\r\n]*(?<!last )\b(?:log ?in|user ?name|user|account) ?:"
                               rb"[^\r\n]*|[^\x21-\x7e]+|[%.!*]")


def _open_to_all(credential: Credential, answers: HalfStream) -> bool:
    """FTP servers that take any password say so before it is sent."""
    if credential.kind != "FTP_OR_POP3_PASS_COMMAND":
        return False
    before = bisect.bisect_left(answers.frames, credential.ctx.frame)
    end = answers.offsets[before] if before < len(answers.frames) else len(answers.data)
    said = bytes(answers.data[max(0, end - 512) : end]).strip().split(b"\n")
    return any(ANY_PASSWORD.match(line) for line in said[-2:])


# How a server of that protocol starts any answer. "@tags :name WORD" is IRC.
ANSWERS = {
    "FTP_OR_POP3_PASS_COMMAND": rb"\d{3}[ -]|\+OK|-ERR|(?:@\S+ )?(?::\S+ )?(?:\d{3}|[A-Z]{4,}) ",
    "SASL_": rb"\d{3}[ -]|\+|-ERR|\* |[\w.$-]+ (?:OK|NO|BAD)\b",
    "IMAP_LOGIN": rb"\+|\* |[\w.$-]+ (?:OK|NO|BAD)\b",
    "HTTP_": rb"HTTP/|\w+/\d\.\d \d{3}",
}


def _judged(credential: Credential, answers: HalfStream) -> Credential:
    """What the server said to this password. A login that nobody answered proves no account."""
    if _refused(credential, answers):
        return replace(credential, refused=True)
    if credential.kind == "TELNET_PASSWORD_TYPED_CLEARTEXT":
        return replace(credential, answered=False)
    if not any(credential.kind.startswith(k) for k in REFUSALS):
        return credential
    said = _said_after(credential.ctx.frame, answers, 200)
    pattern = next((p for k, p in ANSWERS.items() if credential.kind.startswith(k)), rb"")
    if said and re.match(pattern, said):
        return credential
    return replace(credential, answered=False)


def _refused(credential: Credential, answers: HalfStream) -> bool:
    if credential.kind.startswith("TELNET_"):  # one finding for the session: every try has failed
        said = bytes(answers.data[:65536])
        tries = re.split(rb"(?i)\bpassword:", said)[1:]
        refusals = [TELNET_REFUSAL.search(text) for text in tries]
        asked_again = len(tries) > 1 or any(TELNET_LOGIN.search(text) for text in tries)
        return (any(refusals) or asked_again) and all(
            refusal or not TELNET_ASKS_AGAIN.sub(b"", text)
            for refusal, text in zip(refusals, tries, strict=True))
    pattern = next((p for k, p in REFUSALS.items() if credential.kind.startswith(k)), None)
    index = bisect.bisect_right(answers.frames, credential.ctx.frame)
    if pattern is None or index >= len(answers.frames):
        return False
    start = answers.offsets[index]
    return bool(re.search(pattern, bytes(answers.data[start : start + 1024])))


ANY_PASSWORD = re.compile(
    rb"(?i)331[ -][^\r\n]*(?:any password|guest login|anonymous (?:login|access)|e-?mail)")
SNMP_GUESSES = 5  # a manager knows its community; a scanner or a fuzzer goes through a list


def scan_snmp(datagrams: list[UdpDatagram], messages: list[LinkMessage], fp: Fingerprinter, out: ObservationSet) -> None:
    answering = {((item.src, item.sport), snmp_community(item.payload)) for item in datagrams
                 if item.payload[:1] == b"\x30" and snmp_community(item.payload, strict=True)
                 and _pdu_kind(item.payload) == b"\xa2"}
    tried: dict[tuple, set[bytes]] = {}  # different communities that one host sent to one agent
    found: list[tuple[tuple, bytes, Credential]] = []
    for item in datagrams:
        if item.payload[:1] != b"\x30":
            continue
        usual = bool({item.sport, item.dport} & {161, 162})
        community = snmp_community(item.payload, strict=not usual)
        if community is None:
            continue
        # on another port: requests go to the agent, answers come from it, traps go to the manager
        agent = item.dport in (161, 162) if usual else b"\xa2" != _pdu_kind(item.payload)
        client, server = (((item.src, item.sport), (item.dst, item.dport)) if agent
                          else ((item.dst, item.dport), (item.src, item.sport)))
        pair = (item.file, client[0], server)
        kind = _community_reason(item.payload, community, (server, community) in answering)
        if kind == "SNMP_COMMUNITY_WITHOUT_ANSWER":
            tried.setdefault(pair, set()).add(community)
        found.append((pair, community, Credential(
            Context(file=item.file, flow=f"{client[0]}:{client[1]}->{server[0]}:{server[1]}",
                    server=f"{server[0]}:{server[1]}", transport="cleartext", frame=item.frame,
                    ts=item.ts, path="<snmp>"),
            "snmp", kind, fp.fingerprint("source", community))))
    for pair, community, credential in found:
        if len(tried.get(pair, ())) >= SNMP_GUESSES and community in tried[pair]:
            credential = replace(credential, kind="SNMP_COMMUNITY_GUESSES_WITHOUT_ANSWER")
        out.credentials.append(credential)
    for item in messages:  # RFC 4789: SNMP straight on Ethernet
        community = snmp_community(item.payload) if item.kind == "snmp" else None
        if community:
            out.credentials.append(Credential(
                Context(file=item.file, flow=f"{item.src}->{item.dst}", server=item.dst,
                        transport="cleartext", frame=item.frame, ts=item.ts, path="<snmp>"),
                "snmp", _community_reason(item.payload, community, True), fp.fingerprint("source", community)))


def _community_reason(message: bytes, community: bytes, answered: bool) -> str:
    # a trap only reports; its community need not open the device that sent it
    if _pdu_kind(message) in (b"\xa4", b"\xa7"):
        return "SNMP_TRAP_COMMUNITY_CLEARTEXT"
    # programs try "public" on every host; it opens a device only if the device answers
    if not answered:
        return ("SNMP_DEFAULT_COMMUNITY_WITHOUT_ANSWER" if community.lower() in (b"public", b"private")
                else "SNMP_COMMUNITY_WITHOUT_ANSWER")
    return "SNMP_COMMUNITY_CLEARTEXT"


def _pdu_kind(message: bytes) -> bytes:
    """The byte that follows the version and the community of a message already read."""
    at = 2 + (message[1] & 0x7F if message[1] & 0x80 else 0)
    at += 2 + message[at + 1]
    return message[at + 2 + message[at + 1] :][:1]


def _line_credentials(conn, half, data, protocol, transport, fp, out) -> None:
    offset = 0
    user = b""
    # IRC names the account after the password, with NICK, or SERVER between two servers (RFC 2812)
    names = {m[1].strip().upper() for m in re.finditer(rb"(?im)^(?:USER|NICK|SERVER) ([^\r\n]+)", data)}
    awaited = 0  # base64 lines until the one that holds the secret
    for line in data.split(b"\n")[:20000]:
        stripped = line.strip(b"\r")
        upper = stripped.upper()

        def add(kind: str, value: bytes, at: int = offset) -> None:
            out.credentials.append(Credential(
                _ctx(conn, half, at, transport, f"<{protocol}>"), protocol, kind,
                fp.fingerprint("source", value)))

        if upper.startswith(b"USER "):
            user = upper[5:].strip()
        if awaited:
            awaited = awaited - 1 if BASE64_LINE.match(stripped) else 0
            if awaited == 0 and BASE64_LINE.match(stripped):
                add("SASL_PASSWORD_CLEARTEXT", stripped)
        sasl = SASL_START.match(stripped)
        if sasl and not (sasl[2] and sasl[1].upper() == b"PLAIN"):
            awaited = 1 if sasl[1].upper() == b"PLAIN" or sasl[2] else 2
        elif sasl and not upper.startswith(b"AUTH "):  # IMAP with an initial response, RFC 4959
            add("SASL_PLAIN_CLEARTEXT", sasl[2])
        irc = IRC_SECRET.match(stripped)
        if irc:
            add("IRC_PASSWORD_CLEARTEXT", irc[1] or irc[2])
        for command, kind in LINE_CMDS.items():
            # packets can be out of order: then the name stands elsewhere in the stream
            named = {user} if user else names
            if command == b"PASS" and named and named <= set(ANONYMOUS_FTP):
                continue
            if upper.startswith(command + b" ") and len(stripped) > len(command) + 1:
                value = stripped[len(command) + 1 :]
                out.credentials.append(Credential(
                    _ctx(conn, half, offset, transport, f"<{protocol}>"), protocol, kind,
                    fp.fingerprint("source", value), attack=is_attack(user, value),
                    nameless=command == b"PASS" and not named,
                ))
        imap = IMAP_LOGIN.match(stripped)
        if imap and (re.search(rb"\d", imap[1]) or conn.to_client.data[:2] == b"* "):
            out.credentials.append(Credential(
                _ctx(conn, half, offset, transport, f"<{protocol}>"), protocol,
                "IMAP_LOGIN_CLEARTEXT", fp.fingerprint("source", stripped),
                attack=is_attack(stripped.replace(b'" "', b" ")),
            ))
        offset += len(line) + 1
    for match in XMPP_PLAIN.finditer(data):
        out.credentials.append(Credential(
            _ctx(conn, half, match.start(), transport, f"<{protocol}>"), protocol,
            "XMPP_SASL_PLAIN_CLEARTEXT", fp.fingerprint("source", match[1])))
    login = _tds_password(data)
    if login is not None:
        out.credentials.append(Credential(
            _ctx(conn, half, login[0], transport, "<tds>"), "tds",
            "MSSQL_LOGIN7_PASSWORD_CLEARTEXT", fp.fingerprint("source", login[1])))
    for match in REDIS_AUTH.finditer(data):
        out.credentials.append(Credential(
            _ctx(conn, half, match.start(), transport, f"<{protocol}>"), protocol,
            "REDIS_AUTH_CLEARTEXT", fp.fingerprint("source", data[match.start(): match.end() + 64]),
        ))


def _typed_after(stream: HalfStream, frame: int) -> bool:
    """The client sent characters after that frame, not only Telnet options and line ends."""
    start = next((o for o, f in zip(stream.offsets, stream.frames, strict=False) if f > frame), None)
    if start is None:
        return False
    sent = re.sub(rb"\xff(?:[\xfb-\xfe].|\xfa.*?\xff\xf0|.)", b"", bytes(stream.data[start:][:4096]),
                  flags=re.DOTALL)
    return bool(sent.strip(b"\r\n\0"))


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
    if (protocol == "telnet" or TELNET_NEGOTIATION.match(server)) and prompt:
        out.credentials.append(Credential(
            _ctx(conn, to_client, prompt.start(), transport, "<telnet>"), "telnet",
            "TELNET_PASSWORD_PROMPT_CLEARTEXT" if _typed_after(
                to_server, to_client.frame_at(prompt.start())) else
            "TELNET_PASSWORD_PROMPT_WITHOUT_ANSWER",
            fp.fingerprint("source", bytes(to_server.data[:256])),
        ))
    typed = protocol == "telnet" and not prompt and re.search(
        rb"(?i)\bpassword: ?([^\s\xff]{4,})\r?\n", bytes(to_server.data[:65536]))
    if typed:  # the client side holds the prompt too, as in traffic made by a script
        out.credentials.append(Credential(
            _ctx(conn, to_server, typed.start(), transport, "<telnet>"), "telnet",
            "TELNET_PASSWORD_TYPED_CLEARTEXT", fp.fingerprint("source", typed[1])))
    switch = server.find(b"\xfemysql_clear_password\x00")
    if switch >= 0 and to_server.data:
        out.credentials.append(Credential(
            _ctx(conn, to_client, switch, transport, "<mysql>"), "mysql",
            "MYSQL_CLEAR_PASSWORD_PLUGIN", fp.fingerprint("source", bytes(to_server.data[:512])),
        ))
    client = bytes(to_server.data[:65536])
    socks = _socks5_password(client, server)
    if socks is not None:
        out.credentials.append(Credential(
            _ctx(conn, to_server, 0, transport, "<socks>"), "socks",
            "SOCKS5_PASSWORD_CLEARTEXT", fp.fingerprint("source", socks)))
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


def _tds_password(data: bytes) -> tuple[int, bytes] | None:
    """Password of a TDS LOGIN7 message (MS-TDS 2.2.6.4). Its encoding is a fixed XOR, no key."""
    pos = 0
    for _ in range(4):  # LOGIN7 follows the PRELOGIN message
        if pos + 8 > len(data):
            return None
        kind, length = data[pos], int.from_bytes(data[pos + 2 : pos + 4], "big")
        if kind not in (0x10, 0x12) or length < 8:
            return None
        body = data[pos + 8 : pos + length]
        if kind == 0x10 and len(body) >= 94 and body[4:8][3] in (0x70, 0x71, 0x72, 0x73, 0x74):
            start = int.from_bytes(body[44:46], "little")
            size = 2 * int.from_bytes(body[46:48], "little")
            if size and 94 <= start and start + size <= len(body):
                return pos, body[start : start + size]
            return None
        pos += length
    return None


def _socks5_password(client: bytes, server: bytes) -> bytes | None:
    """RFC 1929: the server chose method 2, then the client sends user name and password."""
    if client[:1] != b"\x05" or server[:2] != b"\x05\x02" or len(client) < 2:
        return None
    pos = 2 + client[1]
    if client[pos : pos + 1] != b"\x01" or pos + 1 >= len(client):
        return None
    pos += 2 + client[pos + 1]
    if pos >= len(client):
        return None
    password = client[pos + 1 : pos + 1 + client[pos]]
    return password if password and len(password) == client[pos] else None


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
    end = min(len(data), pos + length)
    for name in (b"\x00\x04MQTT", b"\x00\x06MQIsdp"):
        if data[pos : pos + len(name)] == name:
            return _mqtt_password(data[:end], pos + len(name))
    return None


def _mqtt_password(data: bytes, pos: int) -> bytes | None:
    """The password field itself. The flag alone proves nothing: a broken client may set it."""
    if pos + 4 > len(data) or not data[pos + 1] & 0x40:
        return None
    level, flags = data[pos], data[pos + 1]
    pos += 4

    def properties(at: int) -> int:
        size, shift = 0, 0
        while at < len(data):
            size |= (data[at] & 0x7F) << shift
            shift += 7
            at += 1
            if not data[at - 1] & 0x80:
                break
        return at + size

    def text(at: int) -> tuple[bytes, int]:
        size = int.from_bytes(data[at : at + 2], "big")
        return data[at + 2 : at + 2 + size], at + 2 + size

    if level == 5:
        pos = properties(pos)
    _, pos = text(pos)  # client identifier
    if flags & 0x04:
        if level == 5:
            pos = properties(pos)
        _, pos = text(pos)
        _, pos = text(pos)
    if flags & 0x80:
        _, pos = text(pos)
    password, end = text(pos)
    return password if password and end <= len(data) else None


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
