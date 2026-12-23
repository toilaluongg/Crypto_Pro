"""Small, budgeted HTTP/1.x message parser for reassembled or decrypted streams."""

from __future__ import annotations

import zlib
from dataclasses import dataclass, field

from .reassembly import HalfStream

METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ", b"HEAD ", b"OPTIONS ", b"LIST ")
MAX_BODY = 2 * 1024 * 1024
MAX_MESSAGES = 10_000
MAX_UNPACKED = 32 * 1024 * 1024  # of one stream: a few KB of gzip can hold gigabytes


@dataclass
class HttpMessage:
    is_request: bool
    method: str | None
    path: str | None
    status: int | None
    headers: dict[str, str]
    body: bytes = field(repr=False)
    frame: int = 1
    ts: float = 0.0
    unpacked: bool = False  # the body was compressed on the wire


def looks_like_http(data: bytes | bytearray) -> bool:
    return bytes(data[:8]).startswith(METHODS) or bytes(data[:5]) == b"HTTP/"


def parse_http_stream(half: HalfStream) -> list[HttpMessage]:
    data = bytes(half.data)
    messages: list[HttpMessage] = []
    pos, budget = 0, MAX_UNPACKED
    while pos < len(data) and len(messages) < MAX_MESSAGES:
        header_end = data.find(b"\r\n\r\n", pos, pos + 65536)
        if header_end < 0:
            break
        head = data[pos:header_end].decode("latin-1")
        lines = head.split("\r\n")
        start = lines[0]
        headers: dict[str, str] = {}
        for line in lines[1:100]:
            if ":" in line:
                name, value = line.split(":", 1)
                headers[name.strip().lower()] = value.strip()
        body_start = header_end + 4
        message = _start_line(start, headers, b"")
        if message is None:
            break
        message.body, consumed = _read_body(data, body_start, headers, message)
        encoding = headers.get("content-encoding", "").lower()
        if encoding in ("gzip", "x-gzip", "deflate") and message.body and budget > 0:
            plain = _unpack(message.body, encoding, min(MAX_BODY, budget))
            if plain:
                message.body, message.unpacked = plain, True
                budget -= len(plain)
        message.frame = half.frame_at(pos)
        message.ts = half.time_at(pos)
        messages.append(message)
        pos = body_start + consumed
    return messages


def _unpack(body: bytes, encoding: str, limit: int) -> bytes:
    """gzip or deflate (RFC 9110, 8.4.1), also when the capture lost the end. "deflate" comes with
    and without the zlib header."""
    for window in ((16 + zlib.MAX_WBITS,) if "gzip" in encoding else (zlib.MAX_WBITS, -zlib.MAX_WBITS)):
        try:
            return zlib.decompressobj(window).decompress(body, limit)
        except zlib.error:
            continue
    return b""


def _read_body(data: bytes, start: int, headers: dict[str, str],
               message: HttpMessage) -> tuple[bytes, int]:
    """(the first MAX_BODY bytes, length on the wire), by RFC 9112, 6.3. A body that the capture
    does not hold in full ends with the stream: status and headers still count."""
    if not message.is_request and (message.status in (204, 304) or (message.status or 0) < 200
                                   or data.startswith(b"HTTP/1.", start)):
        return b"", 0  # the last case: an answer to HEAD announces a length and sends no body
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = bytearray()
        pos = start
        while True:
            line_end = data.find(b"\r\n", pos)
            if line_end < 0:
                return bytes(body), len(data) - start
            try:
                size = int(data[pos:line_end].split(b";")[0], 16)
                if size < 0:
                    raise ValueError
            except ValueError:
                return bytes(body), len(data) - start
            pos = line_end + 2
            if size == 0:
                return bytes(body), pos + 2 - start
            body.extend(data[pos : pos + min(size, MAX_BODY - len(body))])
            pos += size + 2
    to_the_end = 0 if message.is_request else len(data) - start  # HTTP/1.0: ends with the connection
    try:
        length = int(headers.get("content-length", to_the_end))
    except ValueError:
        length = to_the_end
    length = max(0, length)
    return data[start : start + min(length, MAX_BODY)], length


def _start_line(start: str, headers: dict[str, str], body: bytes) -> HttpMessage | None:
    parts = start.split(" ", 2)
    if start.startswith("HTTP/") and len(parts) >= 2 and parts[1].isdigit():
        return HttpMessage(False, None, None, int(parts[1]), headers, body)
    if len(parts) == 3 and parts[2].startswith("HTTP/"):
        return HttpMessage(True, parts[0], parts[1][:4096], None, headers, body)
    return None


def pair_exchanges(
    requests: list[HttpMessage], responses: list[HttpMessage]
) -> list[tuple[HttpMessage, HttpMessage | None]]:
    """Responses arrive in request order. "100 Continue" comes before the real one."""
    responses = [r for r in responses if not 100 <= (r.status or 0) < 200 or r.status == 101]
    pairs: list[tuple[HttpMessage, HttpMessage | None]] = []
    for index, request in enumerate(requests):
        pairs.append((request, responses[index] if index < len(responses) else None))
    return pairs
