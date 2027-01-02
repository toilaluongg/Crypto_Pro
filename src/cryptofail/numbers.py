"""Number theory the attacks need: primes, roots, CRT, polynomial roots and integral LLL."""

from __future__ import annotations

import math
import random
import secrets
from collections.abc import Sequence


def primes_below(bound: int) -> list[int]:
    sieve = bytearray([1]) * bound
    sieve[:2] = b"\0\0"
    for i in range(2, math.isqrt(bound) + 1):
        if sieve[i]:
            sieve[i * i :: i] = bytes(len(range(i * i, bound, i)))
    return [i for i in range(bound) if sieve[i]]


def probably_prime(n: int, rounds: int = 24) -> bool:
    """Miller-Rabin with random bases: a composite passes with chance at most 4^-rounds."""
    if n < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % small == 0:
            return n == small
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(rounds):
        x = pow(2 + secrets.randbelow(n - 3), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def integer_root(x: int, k: int) -> int:
    """The largest r with r^k <= x."""
    if x < 2:
        return x
    r = 1 << (x.bit_length() + k - 1) // k
    while True:
        better = ((k - 1) * r + x // r ** (k - 1)) // k
        if better >= r:
            return r
        r = better


def crt(residues: Sequence[int], moduli: Sequence[int]) -> int:
    """x mod product(moduli), for pairwise coprime moduli."""
    x, m = 0, 1
    for a, n in zip(residues, moduli, strict=True):
        x += m * ((a - x) * pow(m, -1, n) % n)
        m *= n
    return x


def egcd(a: int, b: int) -> tuple[int, int, int]:
    x0, x1, y0, y1 = 1, 0, 0, 1
    while b:
        q, a, b = a // b, b, a % b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def solve_linear(a: int, b: int, m: int, limit: int = 4096) -> list[int]:
    """Every x with a*x = b (mod m), or nothing when there are more than `limit`."""
    a, b = a % m, b % m
    g = math.gcd(a, m)
    if b % g or g > limit:
        return []
    step = m // g
    first = b // g * pow(a // g, -1, step) % step if step > 1 else 0
    return [first + i * step for i in range(g)]


# --- roots of a polynomial over a finite field -------------------------------------------------


class PrimeField:
    def __init__(self, p: int) -> None:
        self.size = p

    def add(self, a: int, b: int) -> int:
        return (a + b) % self.size

    def sub(self, a: int, b: int) -> int:
        return (a - b) % self.size

    def mul(self, a: int, b: int) -> int:
        return a * b % self.size

    def inv(self, a: int) -> int:
        return pow(a, -1, self.size)


class GF128:
    """GF(2^128) of GCM, with bit i of the integer as the coefficient of x^i."""

    size = 1 << 128

    @staticmethod
    def load(block: bytes) -> int:
        return int(f"{int.from_bytes(block, 'big'):0128b}"[::-1], 2)

    @staticmethod
    def dump(value: int) -> bytes:
        return int(f"{value:0128b}"[::-1], 2).to_bytes(16, "big")

    @staticmethod
    def add(a: int, b: int) -> int:
        return a ^ b

    sub = add

    @staticmethod
    def mul(a: int, b: int) -> int:
        table = [0, a, a << 1, a << 1 ^ a]
        table += [t ^ a << 2 for t in table]
        table += [t ^ a << 3 for t in table]
        out = 0
        for shift in range(124, -1, -4):
            out = out << 4 ^ table[b >> shift & 15]
        for _ in range(2):
            high = out >> 128
            out = out & (1 << 128) - 1 ^ high ^ high << 1 ^ high << 2 ^ high << 7
        return out

    def inv(self, a: int) -> int:
        out, power = 1, a
        for _ in range(127):
            power = self.mul(power, power)
            out = self.mul(out, power)
        return out


Poly = list[int]  # coefficients, lowest degree first, no trailing zero


def _trim(f: Poly) -> Poly:
    while f and f[-1] == 0:
        f.pop()
    return f


def _mod(field, f: Poly, g: Poly) -> Poly:
    f = f[:]
    lead = field.inv(g[-1])
    while len(f) >= len(g):
        c, shift = field.mul(f[-1], lead), len(f) - len(g)
        for i, x in enumerate(g):
            f[i + shift] = field.sub(f[i + shift], field.mul(c, x))
        f.pop()
        _trim(f)
    return f


def _mulmod(field, a: Poly, b: Poly, g: Poly) -> Poly:
    out = [0] * (len(a) + len(b) - 1) if a and b else []
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                out[i + j] = field.add(out[i + j], field.mul(x, y))
    return _mod(field, _trim(out), g)


def _gcd(field, a: Poly, b: Poly) -> Poly:
    while b:
        a, b = b, _mod(field, a, b)
    if a:
        lead = field.inv(a[-1])
        a = [field.mul(x, lead) for x in a]
    return a


def _power(field, base: Poly, exponent: int, g: Poly) -> Poly:
    out: Poly = [1]
    while exponent:
        if exponent & 1:
            out = _mulmod(field, out, base, g)
        base = _mulmod(field, base, base, g)
        exponent >>= 1
    return out


def _subtract(field, a: Poly, b: Poly) -> Poly:
    size = max(len(a), len(b))
    a, b = a + [0] * (size - len(a)), b + [0] * (size - len(b))
    return _trim([field.sub(x, y) for x, y in zip(a, b, strict=True)])


def polynomial_roots(field, f: Poly) -> list[int]:
    """All roots in the field (Cantor-Zassenhaus; the trace map in characteristic 2)."""
    f = _trim(f[:])
    if len(f) < 2:
        return []
    rng = random.Random(1)
    x: Poly = _mod(field, [0, 1], f) if len(f) == 2 else [0, 1]
    linear = (
        _gcd(field, f, _subtract(field, _power(field, x, field.size, f), x)) if len(f) > 2 else f
    )
    todo, roots = [linear], []
    while todo:
        g = todo.pop()
        if len(g) < 2:
            continue
        if len(g) == 2:
            roots.append(field.mul(field.sub(0, g[0]), field.inv(g[1])))
            continue
        while True:
            if field.size % 2:
                h = _power(field, [rng.randrange(field.size), 1], field.size // 2, g)
                h = _subtract(field, h, [1])
            else:
                term = _mod(field, [0, rng.randrange(1, field.size)], g)
                h = term
                for _ in range(field.size.bit_length() - 2):
                    term = _mulmod(field, term, term, g)
                    h = _subtract(field, h, term)
            part = _gcd(field, g, h)
            if 1 < len(part) < len(g):
                break
        todo.append(part)
        # g divided by part, found as the factor that is left: gcd(g, h^(q-1) - 1) is not needed
        quotient, rest = [], g[:]
        while len(rest) >= len(part):
            c = field.mul(rest[-1], field.inv(part[-1]))
            quotient.insert(0, c)
            shift = len(rest) - len(part)
            for i, y in enumerate(part):
                rest[i + shift] = field.sub(rest[i + shift], field.mul(c, y))
            rest.pop()
        todo.append(_trim(quotient))
    return roots


# --- lattices ------------------------------------------------------------------------------------


def lll(rows: list[list[int]]) -> list[list[int]]:
    """Integral LLL with delta = 3/4 (Cohen, A Course in Computational Algebraic Number Theory,
    Algorithm 2.6.7). Rows must be linearly independent."""
    b = [row[:] for row in rows]
    n = len(b)
    d = [1] + [0] * n  # d[i + 1] is the Gram determinant of the first i + 1 rows
    lam = [[0] * n for _ in range(n)]

    def dot(u: list[int], v: list[int]) -> int:
        return sum(x * y for x, y in zip(u, v, strict=True))

    def reduce(k: int, j: int) -> None:
        if 2 * abs(lam[k][j]) <= d[j + 1]:
            return
        q = (2 * lam[k][j] + d[j + 1]) // (2 * d[j + 1])
        b[k] = [x - q * y for x, y in zip(b[k], b[j], strict=True)]
        lam[k][j] -= q * d[j + 1]
        for i in range(j):
            lam[k][i] -= q * lam[j][i]

    d[1] = dot(b[0], b[0])
    k, done = 1, 0
    while k < n:
        if k > done:
            done = k
            for j in range(k + 1):
                u = dot(b[k], b[j])
                for i in range(j):
                    u = (d[i + 1] * u - lam[k][i] * lam[j][i]) // d[i]
                if j < k:
                    lam[k][j] = u
                else:
                    d[k + 1] = u
        reduce(k, k - 1)
        if 4 * d[k + 1] * d[k - 1] < 3 * d[k] ** 2 - 4 * lam[k][k - 1] ** 2:
            b[k], b[k - 1] = b[k - 1], b[k]
            for j in range(k - 1):
                lam[k][j], lam[k - 1][j] = lam[k - 1][j], lam[k][j]
            m = lam[k][k - 1]
            new = (d[k - 1] * d[k + 1] + m * m) // d[k]
            for i in range(k + 1, done + 1):
                t = lam[i][k]
                lam[i][k] = (d[k + 1] * lam[i][k - 1] - m * t) // d[k]
                lam[i][k - 1] = (new * t + m * lam[i][k]) // d[k + 1]
            d[k] = new
            k = max(k - 1, 1)
        else:
            for j in range(k - 2, -1, -1):
                reduce(k, j)
            k += 1
    return b
