"""Weeks 1-3: Vigenère, repeating XOR, a keystream used twice, and the RC4 second-byte bias."""

from __future__ import annotations

import math
import re
from collections import Counter

from .common import FREQUENT, Proof, attack, letter_score, readable


def _shift(text: str, key: list[int], sign: int) -> str:
    out, i = [], 0
    for c in text:
        if c.isascii() and c.isalpha():
            base = 65 if c.isupper() else 97
            c = chr((ord(c) - base + sign * key[i % len(key)]) % 26 + base)
            i += 1
        out.append(c)
    return "".join(out)


def _check_vigenere(proof: Proof, text: str) -> bool:
    key, plain = proof.secret["key"], proof.secret["plain"]
    return _shift(plain, key, 1) == text and readable(plain.encode())


@attack("vigenere", _check_vigenere, text="text")
def vigenere(text: str) -> Proof | None:
    letters = [ord(c) - 97 for c in re.sub(r"[^a-z]", "", text.lower())]
    if len(letters) < 60 or len(letters) < 0.5 * len(text):
        return None
    for size in range(1, min(24, len(letters) // 15) + 1):
        columns = [letters[i::size] for i in range(size)]
        coincidence = (
            sum(
                sum(n * (n - 1) for n in Counter(c).values()) / (len(c) * (len(c) - 1))
                for c in columns
            )
            / size
        )
        if coincidence < 0.055:  # 0.038 for random letters, 0.066 for English
            continue
        key = []
        for column in columns:
            count = Counter(column)
            key.append(
                min(
                    range(26),
                    key=lambda k: sum(
                        (count[(ord(c) - 97 + k) % 26] - len(column) * f / 100) ** 2
                        / (len(column) * f / 100)
                        for c, f in FREQUENT.items()
                    ),
                )
            )
        plain = _shift(text, key, -1)
        if readable(plain.encode()):
            if not any(key):
                return None  # it was never encrypted
            return Proof(
                f"giải ra văn bản đọc được với khóa dài {size} chữ; mã hóa lại khớp bản mã",
                {"chu kỳ khóa": str(size)},
                {"key": key, "plain": plain},
            )
    return None


def _check_xor(proof: Proof, ct: bytes) -> bool:
    key = proof.secret["key"]
    return len(key) * 4 <= len(ct) and not readable(ct) and readable(
        bytes(c ^ key[i % len(key)] for i, c in enumerate(ct))
    )


@attack("repeating_xor", _check_xor, ct="bytes")
def repeating_xor(ct: bytes) -> Proof | None:
    if readable(ct):
        return None  # plain text already; a "key" of 0x20 would only change the case
    for size in range(1, min(40, len(ct) // 8) + 1):
        columns = [ct[i::size] for i in range(size)]
        same = sum(sum(n * (n - 1) for n in Counter(c).values()) for c in columns)
        if same / sum(len(c) * (len(c) - 1) for c in columns) < 0.03:  # 1/256 for random bytes
            continue
        key = bytes(
            max(range(256), key=lambda k: letter_score(bytes(b ^ k for b in c))) for c in columns
        )
        plain = bytes(c ^ key[i % size] for i, c in enumerate(ct))
        if readable(plain):
            return Proof(
                f"XOR với một khóa lặp dài {size} byte cho ra văn bản đọc được",
                {"độ dài khóa": f"{size} byte"},
                {"key": key},
            )
    return None


def _check_keystream(proof: Proof, nonce: list[bytes], ct: list[bytes], pt: list[bytes]) -> bool:
    i, j, known = proof.secret["i"], proof.secret["j"], proof.secret["known"]
    size = min(len(ct[i]), len(ct[j]), len(known))
    other = bytes(a ^ b ^ c for a, b, c in zip(ct[i], ct[j], known, strict=False))
    return i != j and known in pt and len(known) == len(ct[i]) and size >= 8 and readable(other)


@attack("keystream_reuse", _check_keystream, nonce="bytes*?", ct="bytes*", pt="msg*")
def keystream_reuse(nonce: list[bytes], ct: list[bytes], pt: list[bytes]) -> Proof | None:
    for known in pt:
        for i, first in enumerate(ct):
            if len(first) != len(known):
                continue
            stream = bytes(a ^ b for a, b in zip(first, known, strict=True))
            for j, second in enumerate(ct):
                other = bytes(a ^ b for a, b in zip(stream, second, strict=False))
                if i != j and first != second and readable(other):
                    return Proof(
                        f"với P₁ đã cho, Z = P₁ ⊕ C₁ mở được {len(other)} byte "
                        f"của bản mã thứ {j + 1}, không cần khóa",
                        {"số byte đọc được": str(len(other))},
                        {"i": i, "j": j, "known": known},
                    )
    return None


def _poisson_tail(count: int, mean: float) -> float:
    """P(X >= count) for a Poisson variable, summed until the terms vanish."""
    term = math.exp(-mean + count * math.log(mean) - math.lgamma(count + 1))
    total, k = 0.0, count
    while term > total * 1e-12:
        total += term
        k += 1
        term *= mean / k
    return total


def _check_rc4(proof: Proof, second_bytes: bytes) -> bool:
    count = second_bytes.count(proof.secret["value"])
    return 256 * _poisson_tail(count, len(second_bytes) / 256) < 1e-5


@attack("rc4_bias", _check_rc4, second_bytes="bytes")
def rc4_bias(second_bytes: bytes) -> Proof | None:
    if len(second_bytes) < 2048:
        return None
    ((value, count),) = Counter(second_bytes).most_common(1)
    mean = len(second_bytes) / 256
    return Proof(
        f"một giá trị xuất hiện {count} lần, ngẫu nhiên thì chỉ khoảng {mean:.0f} lần: "
        "đúng độ lệch Z₂ = 0 của RC4, nên giá trị đó là byte thứ hai của bản rõ",
        {"số phiên": str(len(second_bytes)), "tỉ lệ": f"1/{len(second_bytes) / count:.0f}"},
        {"value": value},
    )
