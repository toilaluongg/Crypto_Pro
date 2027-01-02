"""What every attack shares: the registry, how written values become numbers, and the proof."""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Callable
from dataclasses import dataclass, field

Columns = dict[str, list[str]]  # role -> the values of that column, as written in the input


@dataclass(frozen=True)
class Proof:
    """A certificate that the check accepted. `secret` never leaves this process."""

    statement: str
    facts: dict[str, str] = field(default_factory=dict)
    secret: dict = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class Attack:
    id: str
    roles: dict[str, str]  # role -> kind; "*" after the kind: the whole column, "?": may be absent
    find: Callable[..., Proof | None]
    check: Callable[..., bool]


ATTACKS: dict[str, Attack] = {}


def attack(id: str, check: Callable[..., bool], **roles: str) -> Callable:
    """Register find(**roles) -> Proof. Its proof counts only if check(proof, **roles) agrees."""

    def register(find: Callable[..., Proof | None]) -> Callable[..., Proof | None]:
        ATTACKS[id] = Attack(id, roles, find, check)
        return find

    return register


# --- reading values -----------------------------------------------------------------------------

SCHEMES = ("hex", "dec", "b64")  # how to read a value that more than one encoding allows


def _hex(value: str) -> bytes | None:
    plain = re.sub(r"^0[xX]|[:\s]", "", value)
    if not re.fullmatch(r"[0-9a-fA-F]+", plain):
        return None
    return bytes.fromhex(plain.zfill(len(plain) + len(plain) % 2))


def _b64(value: str) -> bytes | None:
    plain = value.strip().rstrip("=").replace("-", "+").replace("_", "/")
    if len(plain) % 4 == 1 or not re.fullmatch(r"[A-Za-z0-9+/]+", plain):
        return None
    if len(plain) >= 16 and re.fullmatch(r"(0[xX])?([0-9a-f]+|[0-9A-F]+)", plain):
        return None  # hex: read as base64 it would give numbers that nobody wrote
    try:
        return base64.b64decode(plain + "=" * (-len(plain) % 4), validate=True)
    except binascii.Error:
        return None


def decode(value: str, kind: str, scheme: str) -> int | bytes | str:
    """Read one value as int, bytes, msg (bytes that may be plain text) or text."""
    if kind == "text":
        return value
    if kind == "int":
        if re.fullmatch(r"\d+", value.strip()) and (
            scheme == "dec" or not 8 < len(value.strip()) < 24
        ):
            return int(value)  # 65537 is decimal, and long hex without a letter does not happen
        data = _b64(value) if scheme == "b64" and not value.startswith("0x") else None
        data = data or _hex(value) or _b64(value)
        if data is None:
            raise ValueError("not a number")
        return int.from_bytes(data)
    if kind == "msg" and scheme == "dec":
        return value.encode()
    first, second = (_b64, _hex) if scheme == "b64" else (_hex, _b64)
    data = first(value)
    if data is None and (kind == "bytes" or scheme == "b64"):
        data = second(value)
    if data is None:
        if kind == "bytes":
            raise ValueError("not bytes")
        return value.encode()
    return data


def read_columns(roles: dict[str, str], columns: Columns, scheme: str) -> dict | None:
    """Arguments for an attack, or None when a column it needs is missing or unreadable."""
    out = {}
    for role, spec in roles.items():
        kind = spec.rstrip("*?")
        values = columns.get(role) or []
        if not values:
            if "?" not in spec:
                return None
            out[role] = [] if "*" in spec else None
            continue
        try:
            read = [decode(v, kind, scheme) for v in (values if "*" in spec else values[:1])]
        except ValueError:
            return None
        out[role] = read if "*" in spec else read[0]
    return out


def prove(id: str, columns: Columns) -> Proof | None:
    """Run one attack on the named columns and return its proof, if the check accepts one."""
    chosen = ATTACKS[id]
    tried = []
    for scheme in SCHEMES:
        arguments = read_columns(chosen.roles, columns, scheme)
        if arguments is None or arguments in tried:
            continue
        tried.append(arguments)
        try:
            proof = chosen.find(**arguments)
            if proof is not None and chosen.check(proof, **arguments):
                return proof
        except (ValueError, ZeroDivisionError, OverflowError, IndexError, TypeError):
            continue  # the columns do not hold what this attack expects
    return None


# --- recognising text ---------------------------------------------------------------------------

COMMON = {
    "the",
    "and",
    "for",
    "with",
    "from",
    "this",
    "that",
    "have",
    "will",
    "your",
    "you",
    "are",
    "not",
    "all",
    "was",
    "our",
    "order",
    "please",
    "account",
    "amount",
    "send",
    "before",
    "after",
    "meeting",
    "payment",
    "server",
    "user",
    "role",
    "time",
    "is",
    "to",
    "of",
    "in",
    "at",
    "by",
    "on",
    "be",
    "it",
    "we",
    "as",
}
FREQUENT = {
    c: f
    for c, f in zip(
        "etaoinshrdlcumwfgypbvkjxqz",
        (
            12.7,
            9.1,
            8.2,
            7.5,
            7.0,
            6.7,
            6.3,
            6.1,
            6.0,
            4.3,
            4.0,
            2.8,
            2.8,
            2.4,
            2.4,
            2.2,
            2.0,
            2.0,
            1.9,
            1.5,
            1.0,
            0.8,
            0.2,
            0.2,
            0.1,
            0.1,
        ),
        strict=True,
    )
}


def readable(data: bytes) -> bool:
    """English text or structured text such as JSON; random bytes pass with negligible chance."""
    if len(data) < 8 or any(not (32 <= b < 127 or b in (9, 10, 13)) for b in data):
        return False
    words = re.findall(r"[a-z]+", data.decode("ascii").lower())
    letters = sum(map(len, words))
    return letters >= 0.5 * len(data) and sum(w in COMMON for w in words) >= 1 + len(data) // 80


def letter_score(data: bytes) -> float:
    """Higher is closer to English. Used to rank single-byte keys."""
    score = 0.0
    for b in data:
        c = chr(b).lower()
        if c in FREQUENT:
            score += FREQUENT[c]
        elif c == " ":
            score += 13
        elif not (32 <= b < 127 or b in (9, 10, 13)):
            score -= 30
        else:
            score -= 2
    return score


def groups(keys: list) -> list[list[int]]:
    """Positions that hold the same value, for every value seen more than once."""
    seen: dict = {}
    for i, key in enumerate(keys):
        seen.setdefault(key, []).append(i)
    return [where for where in seen.values() if len(where) > 1]
