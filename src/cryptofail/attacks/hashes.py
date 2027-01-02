"""Weeks 9-10 and 14: length extension, CRC as a MAC, JSON Web Tokens, and Merkle trees."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import struct
import zlib
from functools import cache

from ..numbers import primes_below
from .common import Proof, attack

MASK32, MASK64 = (1 << 32) - 1, (1 << 64) - 1


# --- compression functions, so that hashing can resume from a digest ------------------------------


def _rol(x: int, n: int) -> int:
    return (x << n | x >> 32 - n) & MASK32


@cache
def _sha2_constants(bits: int) -> tuple[int, ...]:
    """Fractional bits of the cube roots of the first 64 or 80 primes."""
    from ..numbers import integer_root

    count = 64 if bits == 32 else 80
    return tuple(
        integer_root(p << 3 * bits, 3) & (1 << bits) - 1 for p in primes_below(410)[:count]
    )


def _sha2(state: tuple[int, ...], block: bytes, bits: int) -> tuple[int, ...]:
    mask = (1 << bits) - 1
    a0, a1, b0, b1 = (
        ((2, 13, 22), (6, 11, 25), (7, 18, 3), (17, 19, 10))
        if bits == 32
        else ((28, 34, 39), (14, 18, 41), (1, 8, 7), (19, 61, 6))
    )

    def ror(x: int, n: int) -> int:
        return (x >> n | x << bits - n) & mask

    k = _sha2_constants(bits)
    w = list(struct.unpack(">16" + ("I" if bits == 32 else "Q"), block))
    for i in range(16, len(k)):
        x, y = w[i - 15], w[i - 2]
        w.append(
            (
                w[i - 16]
                + w[i - 7]
                + (ror(x, b0[0]) ^ ror(x, b0[1]) ^ x >> b0[2])
                + (ror(y, b1[0]) ^ ror(y, b1[1]) ^ y >> b1[2])
            )
            & mask
        )
    a, b, c, d, e, f, g, h = state
    for ki, wi in zip(k, w, strict=True):
        t = h + (ror(e, a1[0]) ^ ror(e, a1[1]) ^ ror(e, a1[2])) + (e & f ^ ~e & g) + ki + wi
        u = (ror(a, a0[0]) ^ ror(a, a0[1]) ^ ror(a, a0[2])) + (a & b ^ a & c ^ b & c)
        a, b, c, d, e, f, g, h = (t + u) & mask, a, b, c, (d + t) & mask, e, f, g
    return tuple((x + y) & mask for x, y in zip(state, (a, b, c, d, e, f, g, h), strict=True))


def _sha1(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    w = list(struct.unpack(">16I", block))
    for i in range(16, 80):
        w.append(_rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1))
    a, b, c, d, e = state
    for i, x in enumerate(w):
        f, k = (
            (b & c | ~b & d, 0x5A827999),
            (b ^ c ^ d, 0x6ED9EBA1),
            (b & c | b & d | c & d, 0x8F1BBCDC),
            (b ^ c ^ d, 0xCA62C1D6),
        )[i // 20]
        a, b, c, d, e = (_rol(a, 5) + f + e + k + x) & MASK32, a, _rol(b, 30), c, d
    return tuple((x + y) & MASK32 for x, y in zip(state, (a, b, c, d, e), strict=True))


MD5_SHIFTS = [(7, 12, 17, 22), (5, 9, 14, 20), (4, 11, 16, 23), (6, 10, 15, 21)]


def _md5(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    m = struct.unpack("<16I", block)
    a, b, c, d = state
    for i in range(64):
        f, at = (
            (b & c | ~b & d, i),
            (d & b | ~d & c, 5 * i + 1),
            (b ^ c ^ d, 3 * i + 5),
            (c ^ (b | ~d & MASK32), 7 * i),
        )[i // 16]
        x = (a + f + int(abs(math.sin(i + 1)) * (1 << 32)) + m[at % 16]) & MASK32
        a, b, c, d = d, (b + _rol(x, MD5_SHIFTS[i // 16][i % 4])) & MASK32, b, c
    return tuple((x + y) & MASK32 for x, y in zip(state, (a, b, c, d), strict=True))


# digest size -> name, word format, block size, compression
MERKLE_DAMGARD = {
    16: ("MD5", "<4I", 64, _md5),
    20: ("SHA-1", ">5I", 64, _sha1),
    32: ("SHA-256", ">8I", 64, lambda s, b: _sha2(s, b, 32)),
    64: ("SHA-512", ">8Q", 128, lambda s, b: _sha2(s, b, 64)),
}


def glue_padding(length: int, digest_size: int) -> bytes:
    """The padding a Merkle-Damgård hash appends to a message of this length."""
    block = MERKLE_DAMGARD[digest_size][2]
    field = block // 8
    zeros = -(length + 1 + field) % block
    order = "little" if digest_size == 16 else "big"
    return b"\x80" + bytes(zeros) + (8 * length).to_bytes(field, order)


def resume(digest: bytes, hashed: int, more: bytes) -> bytes:
    """Hash `more` as if `hashed` bytes, ending on a block boundary, had given this digest."""
    _, words, block, compress = MERKLE_DAMGARD[len(digest)]
    state = struct.unpack(words, digest)
    data = more + glue_padding(hashed + len(more), len(digest))
    for i in range(0, len(data), block):
        state = compress(state, data[i : i + block])
    return struct.pack(words, *state)


def _check_extension(proof: Proof, msg: list[bytes], tag: list[bytes]) -> bool:
    i, j, size = proof.secret["i"], proof.secret["j"], proof.secret["size"]
    start = msg[i] + glue_padding(size + len(msg[i]), len(tag[i]))
    return (
        msg[j].startswith(start)
        and len(msg[j]) > len(start)
        and resume(tag[i], size + len(start), msg[j][len(start) :]) == tag[j]
    )


@attack("length_extension", _check_extension, msg="msg*", tag="bytes*")
def length_extension(msg: list[bytes], tag: list[bytes]) -> Proof | None:
    if len(msg) != len(tag):
        return None
    for i, first in enumerate(msg):
        if len(tag[i]) not in MERKLE_DAMGARD:
            continue
        for j, second in enumerate(msg):
            if (
                len(second) <= len(first) + 8
                or not second.startswith(first + b"\x80")
                or len(tag[j]) != len(tag[i])
            ):
                continue
            for size in range(1, 129):
                glue = glue_padding(size + len(first), len(tag[i]))
                more = second[len(first) + len(glue) :]
                if (
                    more
                    and second.startswith(first + glue)
                    and resume(tag[i], size + len(first) + len(glue), more) == tag[j]
                ):
                    name = MERKLE_DAMGARD[len(tag[i])][0]
                    return Proof(
                        f"chạy tiếp {name} từ tag thứ {i + 1} ra đúng tag thứ {j + 1} mà "
                        f"không cần khóa; vậy tag = {name}(K ‖ M)",
                        {"độ dài khóa suy ra": f"{size} byte"},
                        {"i": i, "j": j, "size": size},
                    )
    return None


def _check_crc(proof: Proof, msg: list[bytes], tag: list[bytes]) -> bool:
    order = proof.secret["order"]
    return len(msg) == len(tag) >= 2 and all(
        zlib.crc32(m).to_bytes(4, order) == t for m, t in zip(msg, tag, strict=True)
    )


@attack("crc_as_mac", _check_crc, msg="msg*", tag="bytes*")
def crc_as_mac(msg: list[bytes], tag: list[bytes]) -> Proof | None:
    for order in ("big", "little"):
        proof = Proof(
            f"CRC-32 tính từ dữ liệu, không dùng khóa, khớp cả {len(tag)} tag: "
            "ai cũng tạo được tag hợp lệ",
            {"số bản tin": str(len(tag))},
            {"order": order},
        )
        if _check_crc(proof, msg, tag):
            return proof
    return None


# --- JSON Web Tokens ------------------------------------------------------------------------------

ACCEPTED = {
    "200",
    "201",
    "ok",
    "true",
    "accepted",
    "valid",
    "success",
    "granted",
    "allow",
    "pass",
    "authenticated",
    "hợp lệ",
    "chấp nhận",
}
HMACS = {"HS256": "sha256", "HS384": "sha384", "HS512": "sha512"}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def token_parts(token: str) -> tuple[dict, bytes, bytes]:
    head, body, signature = token.split(".")
    raw = base64.urlsafe_b64decode(head + "=" * (-len(head) % 4))
    return (
        json.loads(raw),
        f"{head}.{body}".encode(),
        base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)),
    )


def _check_confusion(proof: Proof, token, status, key) -> bool:
    i, used = proof.secret["i"], proof.secret["key"]
    header, signed, signature = token_parts(token[i])
    if used is None:
        return (
            str(header.get("alg")).lower() == "none"
            and not signature
            and status[i].strip().lower() in ACCEPTED
        )
    return (
        hmac.compare_digest(hmac.digest(used, signed, HMACS[header["alg"]]), signature)
        and used.strip() == key.strip().encode()
    )


@attack("jwt_alg_confusion", _check_confusion, token="text*", status="text*?", key="text?")
def jwt_alg_confusion(token, status, key) -> Proof | None:
    for i, written in enumerate(token):
        try:
            header, signed, signature = token_parts(written)
        except ValueError:
            continue
        name = str(header.get("alg"))
        if name.lower() == "none" and len(status) == len(token):
            proof = Proof(
                f"token thứ {i + 1} có alg = none, không có chữ ký, mà máy chủ vẫn nhận",
                {"alg": "none"},
                {"i": i, "key": None},
            )
            if _check_confusion(proof, token, status, key):
                return proof
        if name in HMACS and key and "PUBLIC KEY" in key:
            for form in (key.encode(), key.strip().encode(), key.strip().encode() + b"\n"):
                if hmac.compare_digest(hmac.digest(form, signed, HMACS[name]), signature):
                    return Proof(
                        f"chữ ký {name} của token thứ {i + 1} khớp khi lấy chính khóa công "
                        "khai làm khóa HMAC",
                        {"alg": name},
                        {"i": i, "key": form},
                    )
    return None


@cache
def weak_secrets() -> tuple[bytes, ...]:
    """A small guess list in the style of the published default-secret lists."""
    words = [
        "secret",
        "password",
        "key",
        "jwt",
        "token",
        "admin",
        "test",
        "changeme",
        "default",
        "private",
        "supersecret",
        "mysecret",
        "secretkey",
        "jwtsecret",
        "appsecret",
        "letmein",
        "qwerty",
        "welcome",
        "root",
        "dev",
        "demo",
        "example",
        "hello",
        "development",
        "production",
        "staging",
        "auth",
        "session",
        "api",
        "backend",
        "server",
        "login",
        "company",
        "uit",
        "student",
        "crypto",
        "security",
        "master",
        "user",
    ]
    tails = [
        "",
        "1",
        "12",
        "123",
        "1234",
        "12345",
        "123456",
        "!",
        "@123",
        "2023",
        "2024",
        "2025",
        "2026",
        "_key",
        "-key",
        "key",
        "_secret",
        "-secret",
        "secret",
    ]
    return tuple(
        (w2 + t).encode() for w in words for w2 in (w, w.capitalize(), w.upper()) for t in tails
    )


def _check_weak(proof: Proof, token: list[str]) -> bool:
    header, signed, signature = token_parts(token[proof.secret["i"]])
    return hmac.compare_digest(
        hmac.digest(proof.secret["key"], signed, HMACS[header["alg"]]), signature
    )


@attack("jwt_weak_secret", _check_weak, token="text*")
def jwt_weak_secret(token: list[str]) -> Proof | None:
    for i, written in enumerate(token):
        try:
            header, signed, signature = token_parts(written)
        except ValueError:
            continue
        if header.get("alg") not in HMACS:
            continue
        for guess, secret in enumerate(weak_secrets(), 1):
            if hmac.digest(secret, signed, HMACS[header["alg"]]) == signature:
                return Proof(
                    f"đoán ra khóa HMAC sau {guess} lần thử với từ điển; khóa đó tạo lại "
                    f"đúng chữ ký của token thứ {i + 1}",
                    {"độ dài khóa": f"{len(secret)} byte"},
                    {"i": i, "key": secret},
                )
    return None


# --- Merkle trees ---------------------------------------------------------------------------------


def merkle_root(leaves: list[bytes]) -> bytes:
    """Bitcoin's tree: double SHA-256, and an odd level repeats its last node."""
    level = leaves[:]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [
            hashlib.sha256(hashlib.sha256(level[i] + level[i + 1]).digest()).digest()
            for i in range(0, len(level), 2)
        ]
    return level[0]


def _check_merkle(proof: Proof, first, second, root) -> bool:
    return first != second and merkle_root(first) == merkle_root(second) == root


@attack("merkle_duplicate", _check_merkle, first="bytes*", second="bytes*", root="bytes")
def merkle_duplicate(first, second, root) -> Proof | None:
    if len(first) == len(second) or {len(x) for x in first + second} != {32}:
        return None
    return Proof(
        f"danh sách {len(first)} lá và danh sách {len(second)} lá khác nhau nhưng cho cùng một gốc",
        {"số lá": f"{len(first)} và {len(second)}"},
    )
