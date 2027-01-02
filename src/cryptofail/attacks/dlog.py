"""Weeks 7-8 and 14: smooth Diffie-Hellman groups, signature nonces, and the second signature."""

from __future__ import annotations

import hashlib
import math
from itertools import combinations, product

from ..curves import Curve, curves_of
from ..numbers import crt, lll, primes_below, solve_linear
from .common import Proof, attack, groups

SMOOTH_BOUND = 1 << 16


def _check_dh(proof: Proof, p: int, g: int, public: list[int]) -> bool:
    return (
        proof.secret["public"] in public and pow(g, proof.secret["x"], p) == proof.secret["public"]
    )


def _small_log(g: int, h: int, order: int, p: int) -> int | None:
    """Baby-step giant-step: x < order with g^x = h."""
    step = math.isqrt(order) + 1
    table, value = {}, 1
    for i in range(step):
        table.setdefault(value, i)
        value = value * g % p
    giant = pow(value, -1, p)
    for j in range(step + 1):
        if h in table:
            return (j * step + table[h]) % order
        h = h * giant % p
    return None


@attack("dh_smooth_group", _check_dh, p="int", g="int", public="int*")
def dh_smooth_group(p: int, g: int, public: list[int]) -> Proof | None:
    if p.bit_length() < 64 or not 1 < g < p:
        return None
    rest, factors = p - 1, []
    for q in primes_below(SMOOTH_BOUND):
        power = 1
        while rest % q == 0:
            rest, power = rest // q, power * q
        if power > 1:
            factors.append((q, power))
    if rest != 1:  # a large prime is left, so the group keeps its strength
        return None
    target = public[0]
    residues, orders = [], []
    for q, power in factors:
        base, goal = pow(g, (p - 1) // power, p), pow(target, (p - 1) // power, p)
        while power > 1 and pow(base, power // q, p) == 1:  # g need not generate the whole group
            power //= q
        x, unit, size = 0, pow(base, power // q, p), power
        place = 1
        while size > 1:  # one digit of x in base q at a time
            size //= q
            digit = _small_log(unit, pow(goal * pow(base, -x, p), size, p), q, p)
            if digit is None:
                return None
            x += digit * place
            place *= q
        residues.append(x)
        orders.append(power)
    x = crt(residues, orders)
    largest = max(q for q, _ in factors)
    return Proof(
        f"Pohlig–Hellman tìm ra a với g^a = A mod p; thừa số lớn nhất của p − 1 chỉ dài "
        f"{largest.bit_length()} bit",
        {"độ dài p": f"{p.bit_length()} bit", "số thừa số của p − 1": str(len(factors))},
        {"x": x, "public": target},
    )


def _check_elgamal(proof: Proof, p, g, y, r, s, h) -> bool:
    return pow(g, proof.secret["x"], p) == y


@attack("elgamal_k_reuse", _check_elgamal, p="int", g="int", y="int", r="int*", s="int*", h="int*")
def elgamal_k_reuse(p, g, y, r, s, h) -> Proof | None:
    if not len(r) == len(s) == len(h):
        return None
    for where in groups(r):
        for i, j in combinations(where, 2):
            for k in solve_linear(s[i] - s[j], h[i] - h[j], p - 1):
                if pow(g, k, p) != r[i]:
                    continue
                for x in solve_linear(r[i], h[i] - s[i] * k, p - 1):
                    if pow(g, x, p) == y:
                        return Proof(
                            f"chữ ký {i + 1} và {j + 1} cùng r; giải ra khóa x và g^x = y mod p",
                            {"độ dài p": f"{p.bit_length()} bit"},
                            {"x": x},
                        )
    return None


def _hashes(z: list[int], msg: list[bytes], curve: Curve) -> list[list[int]]:
    """The possible integers that were signed: the digests given, or digests of the messages."""
    bits = curve.n.bit_length()
    if z:
        return [[v >> max(0, v.bit_length() - bits) for v in z]]
    return [
        [int.from_bytes(hashlib.new(name, m).digest()[: bits // 8]) for m in msg]
        for name in ("sha256", "sha384", "sha512", "sha1")
    ]


def _check_ecdsa(proof: Proof, public: bytes, **_) -> bool:
    """[d]G = Q, computed by OpenSSL instead of by this package."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    curve = {"P-256": ec.SECP256R1(), "secp256k1": ec.SECP256K1(), "P-384": ec.SECP384R1()}[
        proof.secret["curve"]
    ]
    key = ec.derive_private_key(proof.secret["d"], curve).public_key()
    return public in (
        key.public_bytes(serialization.Encoding.X962, form)
        for form in (
            serialization.PublicFormat.UncompressedPoint,
            serialization.PublicFormat.CompressedPoint,
        )
    )


@attack("ecdsa_k_reuse", _check_ecdsa, public="bytes", r="int*", s="int*", z="int*?", msg="msg*?")
def ecdsa_k_reuse(public, r, s, z, msg) -> Proof | None:
    if len(r) != len(s):
        return None
    pairs = [pair for where in groups(r) for pair in combinations(where, 2)]
    for curve, point in curves_of(public):
        n = curve.n
        for (i, j), signed in product(pairs, _hashes(z, msg, curve)):
            if len(signed) != len(r) or signed[i] == signed[j]:
                continue
            for s2 in (s[j], n - s[j]):  # either half of s may have been published
                if (s[i] - s2) % n == 0:
                    continue
                k = (signed[i] - signed[j]) * pow(s[i] - s2, -1, n) % n
                d = (s[i] * k - signed[i]) * pow(r[i], -1, n) % n
                if d and curve.mul(d, curve.g) == point:
                    return Proof(
                        f"chữ ký {i + 1} và {j + 1} cùng r; giải ra khóa d và "
                        f"[d]G = Q trên {curve.name}",
                        {"đường cong": curve.name},
                        {"d": d, "curve": curve.name},
                    )
    return None


@attack("ecdsa_k_biased", _check_ecdsa, public="bytes", r="int*", s="int*", z="int*?", msg="msg*?")
def ecdsa_k_biased(public, r, s, z, msg) -> Proof | None:
    """Hidden number problem: nonces with zero high bits put the key in a short lattice vector."""
    if not 2 <= len(r) == len(s) or len(set(r)) < len(r):
        return None
    for curve, point in curves_of(public):
        for signed in _hashes(z, msg, curve):
            if len(signed) == len(r):
                for zero in (2, 4, 8):  # the top half, quarter or eighth of k assumed to be zero
                    if proof := _lattice(curve, point, r, s, signed, curve.n.bit_length() // zero):
                        return proof
    return None


def _lattice(curve: Curve, point, r, s, signed, zero: int) -> Proof | None:
    n = curve.n
    count = -(-n.bit_length() // zero) + 2  # two more than the information needs
    if len(r) < count:
        if len(r) * zero < n.bit_length() + 8:
            return None
        count = len(r)
    t = [r[i] * pow(s[i], -1, n) % n for i in range(count)]
    u = [signed[i] * pow(s[i], -1, n) % n for i in range(count)]
    # k = u + t d mod n; scaled by 2^zero, every k is as long as d
    rows = [[n << zero if i == j else 0 for j in range(count)] + [0, 0] for i in range(count)]
    rows += [[v << zero for v in t] + [1, 0], [v << zero for v in u] + [0, n]]
    for row in lll(rows):
        for d in (row[count] % n, -row[count] % n):
            if d and abs(row[count + 1]) == n and curve.mul(d, curve.g) == point:
                longest = max((a + b * d) % n for a, b in zip(u, t, strict=True))
                return Proof(
                    f"lưới (LLL) tìm ra khóa d từ {count} chữ ký và [d]G = Q; "
                    f"mọi k chỉ dài tối đa {longest.bit_length()} bit",
                    {"đường cong": curve.name, "số chữ ký": str(count)},
                    {"d": d, "curve": curve.name},
                )
    return None


def _verifies(curve: Curve, point, r: int, s: int, z: int) -> bool:
    if not (0 < r < curve.n and 0 < s < curve.n):
        return False
    w = pow(s, -1, curve.n)
    at = curve.add(curve.mul(z * w, curve.g), curve.mul(r * w, point))
    return at is not None and at[0] % curve.n == r


def _check_malleable(proof: Proof, public, r, s, z, msg) -> bool:
    i, j, signed = proof.secret["i"], proof.secret["j"], proof.secret["z"]
    return (
        i != j
        and r[i] == r[j]
        and s[i] != s[j]
        and any(
            all(_verifies(curve, point, r[x], s[x], signed) for x in (i, j))
            for curve, point in curves_of(public)
        )
    )


@attack(
    "ecdsa_malleable", _check_malleable, public="bytes", r="int*", s="int*", z="int*?", msg="msg*?"
)
def ecdsa_malleable(public, r, s, z, msg) -> Proof | None:
    if len(r) != len(s):
        return None
    pairs = [pair for where in groups(r) for pair in combinations(where, 2)]
    for curve, point in curves_of(public):
        for (i, j), signed in product(pairs, _hashes(z, msg, curve)):
            same = len(signed) == 1 or (len(signed) == len(r) and signed[i] == signed[j])
            if (
                same
                and s[i] + s[j] == curve.n
                and _verifies(curve, point, r[i], s[i], signed[i % len(signed)])
            ):
                return Proof(
                    f"chữ ký {i + 1} và {j + 1} có s₁ + s₂ = n, cùng r, cùng thông điệp, "
                    "và cả hai đều hợp lệ",
                    {"đường cong": curve.name},
                    {"i": i, "j": j, "z": signed[i % len(signed)]},
                )
    return None
