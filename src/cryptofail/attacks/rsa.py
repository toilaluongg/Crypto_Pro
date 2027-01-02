"""Week 6: keys and uses of RSA that give up a factor or the message."""

from __future__ import annotations

import hashlib
import math
from itertools import combinations

from ..numbers import crt, egcd, integer_root
from .common import Proof, attack, groups

FERMAT_STEPS = 20_000
DIGEST_INFO = {
    "sha1": "3021300906052b0e03021a05000414",
    "sha256": "3031300d060960864801650304020105000420",
    "sha384": "3041300d060960864801650304020205000430",
    "sha512": "3051300d060960864801650304020305000440",
}


def _factored(n: int, p: int, how: str) -> Proof:
    return Proof(
        f"p · q = n với n dài {n.bit_length()} bit: {how}",
        {"độ dài n": f"{n.bit_length()} bit"},
        {"n": n, "p": p},
    )


def _check_factor(proof: Proof, n: list[int], **_) -> bool:
    modulus, p = proof.secret["n"], proof.secret["p"]
    return modulus in n and 1 << 64 < p < modulus and modulus % p == 0


@attack("rsa_close_primes", _check_factor, n="int*")
def rsa_close_primes(n: list[int]) -> Proof | None:
    for modulus in dict.fromkeys(n):
        if modulus.bit_length() < 256 or modulus % 2 == 0:
            continue
        a = math.isqrt(modulus - 1) + 1
        for step in range(FERMAT_STEPS):
            b2 = (a + step) ** 2 - modulus
            b = math.isqrt(b2)
            if b * b == b2:
                if a + step - b > 1:
                    return _factored(
                        modulus,
                        a + step - b,
                        f"Fermat tách được sau {step + 1} bước vì p và q quá gần nhau",
                    )
                break
    return None


@attack("rsa_shared_prime", _check_factor, n="int*")
def rsa_shared_prime(n: list[int]) -> Proof | None:
    for a, b in combinations(dict.fromkeys(n), 2):
        if min(a, b).bit_length() >= 256 and 1 < (p := math.gcd(a, b)) < a:
            return _factored(a, p, f"gcd của hai khóa là thừa số chung dài {p.bit_length()} bit")
    return None


@attack("rsa_small_d", _check_factor, n="int*", e="int*")
def rsa_small_d(n: list[int], e: list[int]) -> Proof | None:
    for modulus, exponent in zip(n, e * len(n) if len(e) == 1 else e, strict=True):
        if modulus.bit_length() < 256:
            continue
        a, b, k0, k1, d0, d1 = exponent, modulus, 0, 1, 1, 0
        while b:
            q = a // b
            a, b = b, a % b
            k0, k1, d0, d1 = k1, q * k1 + k0, d1, q * d1 + d0
            k, d = k1, d1
            if k == 0 or d.bit_length() > modulus.bit_length() // 2 or (exponent * d - 1) % k:
                continue
            total = modulus - (exponent * d - 1) // k + 1  # p + q, if the guess is right
            square = total * total - 4 * modulus
            if square >= 0 and math.isqrt(square) ** 2 == square:
                p = (total + math.isqrt(square)) // 2
                if 1 < p < modulus and modulus % p == 0:
                    return _factored(modulus, p, f"Wiener tìm ra d chỉ dài {d.bit_length()} bit")
    return None


def _check_common(proof: Proof, n, e, c) -> bool:
    i, j, m = proof.secret["i"], proof.secret["j"], proof.secret["m"]
    ns = n * len(c) if len(n) == 1 else n
    return (
        ns[i] == ns[j]
        and e[i] != e[j]
        and pow(m, e[i], ns[i]) == c[i]
        and pow(m, e[j], ns[j]) == c[j]
        and m > 1
    )


@attack("rsa_common_modulus", _check_common, n="int*", e="int*", c="int*")
def rsa_common_modulus(n: list[int], e: list[int], c: list[int]) -> Proof | None:
    ns = n * len(c) if len(n) == 1 else n
    if not len(ns) == len(e) == len(c):
        return None
    for where in groups(ns):
        for i, j in combinations(where, 2):
            g, a, b = egcd(e[i], e[j])
            if g == 1 and e[i] != e[j]:
                m = pow(c[i], a, ns[i]) * pow(c[j], b, ns[i]) % ns[i]
                return Proof(
                    f"từ hai bản mã cùng n, khác e, khôi phục m; m^{e[i]} và m^{e[j]} mod n "
                    "khớp cả hai bản mã",
                    {"độ dài n": f"{ns[i].bit_length()} bit"},
                    {"i": i, "j": j, "m": m},
                )
    return None


def _check_small_e(proof: Proof, n, e, c) -> bool:
    m, power = proof.secret["m"], proof.secret["e"]
    return (
        m > 1
        and power <= 17
        and set(e) == {power}
        and all(m < a and pow(m, power, a) == b for a, b in zip(n, c, strict=True))
    )


@attack("rsa_small_e", _check_small_e, n="int*", e="int*", c="int*")
def rsa_small_e(n: list[int], e: list[int], c: list[int]) -> Proof | None:
    if len(n) != len(c) or len(set(e)) != 1 or not 2 < e[0] <= 17:
        return None
    if any(math.gcd(a, b) > 1 for a, b in combinations(n, 2)):
        return None
    whole = crt(c, n)
    m = integer_root(whole, e[0])
    if m ** e[0] != whole:
        return None
    how = (
        "căn bậc {0} của một bản mã"
        if len(n) == 1
        else f"CRT trên {len(n)} bản mã rồi lấy căn bậc {{0}}"
    )
    return Proof(
        how.format(e[0]) + f" cho ra m; m^{e[0]} mod n khớp mọi bản mã",
        {"e": str(e[0])},
        {"m": m, "e": e[0]},
    )


def encoded_messages(message: bytes, size: int) -> list[int]:
    """PKCS #1 v1.5 signature blocks of this message, one for each common hash."""
    out = []
    for name, prefix in DIGEST_INFO.items():
        info = bytes.fromhex(prefix) + hashlib.new(name, message).digest()
        if size >= len(info) + 11:
            out.append(int.from_bytes(b"\0\1" + b"\xff" * (size - len(info) - 3) + b"\0" + info))
    return out


@attack("rsa_crt_fault", _check_factor, n="int*", e="int*", msg="msg*", sig="int*")
def rsa_crt_fault(n: list[int], e: list[int], msg: list[bytes], sig: list[int]) -> Proof | None:
    modulus, exponent = n[0], e[0]
    for message, signature in zip(msg, sig, strict=True):
        opened = pow(signature, exponent, modulus)
        blocks = encoded_messages(message, (modulus.bit_length() + 7) // 8)
        for block in blocks if opened not in blocks else []:
            if 1 < (p := math.gcd(opened - block, modulus)) < modulus:
                return _factored(
                    modulus,
                    p,
                    "chữ ký hỏng chỉ đúng theo một số nguyên tố, nên "
                    "gcd(sᵉ − EM, n) là thừa số (lỗi CRT)",
                )
    return None
