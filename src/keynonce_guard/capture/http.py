"""Small, budgeted HTTP/1.x message parser for reassembled or decrypted streams."""

from __future__ import annotations

from dataclasses import dataclass, field

from .reassembly import HalfStream

METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ", b"HEAD ", b"OPTIONS ", b"LIST ")
MAX_BODY = 2 * 1024 * 1024
MAX_MESSAGES = 10_000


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


def looks_like_http(data: bytes | bytearray) -> bool:
    return bytes(data[:8]).startswith(METHODS) or bytes(data[:5]) == b"HTTP/"


def parse_http_stream(half: HalfStream) -> list[HttpMessage]:
    data = bytes(half.data)
    messages: list[HttpMessage] = []
    pos = 0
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
        body, consumed = _read_body(data, body_start, headers)
        if body is None:
            break
        message = _start_line(start, headers, body)
        if message is None:
            break
        message.frame = half.frame_at(pos)
        message.ts = half.time_at(pos)
        messages.append(message)
        pos = body_start + consumed
    return messages


def _read_body(data: bytes, start: int, headers: dict[str, str]) -> tuple[bytes | None, int]:
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = bytearray()
        pos = start
        while True:
            line_end = data.find(b"\r\n", pos)
            if line_end < 0:
                return None, 0
            try:
                size = int(data[pos:line_end].split(b";")[0], 16)
            except ValueError:
                return None, 0
            pos = line_end + 2
            if size == 0:
                return bytes(body), pos + 2 - start
            if len(body) + size > MAX_BODY or pos + size > len(data):
                return None, 0
            body.extend(data[pos : pos + size])
            pos += size + 2
    try:
        length = int(headers.get("content-length", "0"))
    except ValueError:
        return None, 0
    if length < 0 or length > MAX_BODY or start + length > len(data):
        return None, 0
    return data[start : start + length], length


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
    """HTTP/1.1 without pipelining: responses arrive in request order."""
    pairs: list[tuple[HttpMessage, HttpMessage | None]] = []
    for index, request in enumerate(requests):
        pairs.append((request, responses[index] if index < len(responses) else None))
    return pairs
