"""Hidden Number Problem recovery for biased ECDSA nonces (NT2205 week 7; Nguyen–Shparlinski 2002,
"The Insecurity of the Digital Signature Algorithm with Partially Known Nonces"; Minerva 2019;
TPM-Fail 2020).

This is the proof that the `SIGNATURE_NONCE_BIASED` precondition is a real, exploitable weakness and
not merely a style note: given several signatures whose nonce is short (the top bits are zero), a
lattice recovers the signing key. It is the same category as the RSA factoring the tool already runs
(Fermat / batch-GCD / Wiener → the private key): classic cryptanalysis of a detected weakness.

It operates on explicit signature vectors passed to it — the project's own test vectors in the test
suite. It is deliberately NOT wired to the telemetry detection path: production telemetry carries
only HMAC fingerprints of nonces, never the raw (r, s, z) a lattice needs, so there is nothing there
to attack. The detector reports the bias condition; this module demonstrates why that condition
matters. Do not point it at third-party signatures.
"""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction


# NIST P-256 (secp256r1) domain parameters.
class P256:
    p = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
    a = p - 3
    b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
    q = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    gx = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
    gy = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
    n_bits = 256


def _inv(x: int, m: int) -> int:
    return pow(x % m, -1, m)


def _point_add(pt: tuple[int, int] | None, qt: tuple[int, int] | None,
               c: type[P256]) -> tuple[int, int] | None:
    if pt is None:
        return qt
    if qt is None:
        return pt
    (x1, y1), (x2, y2) = pt, qt
    if x1 == x2 and (y1 + y2) % c.p == 0:
        return None
    if pt == qt:
        lam = (3 * x1 * x1 + c.a) * _inv(2 * y1, c.p) % c.p
    else:
        lam = (y2 - y1) * _inv(x2 - x1, c.p) % c.p
    x3 = (lam * lam - x1 - x2) % c.p
    y3 = (lam * (x1 - x3) - y1) % c.p
    return (x3, y3)


def scalar_mult(k: int, pt: tuple[int, int], c: type[P256] = P256) -> tuple[int, int] | None:
    result: tuple[int, int] | None = None
    addend: tuple[int, int] | None = pt
    k %= c.q
    while k:
        if k & 1:
            result = _point_add(result, addend, c)
        addend = _point_add(addend, addend, c)
        k >>= 1
    return result


def public_key(d: int, c: type[P256] = P256) -> tuple[int, int]:
    pk = scalar_mult(d, (c.gx, c.gy), c)
    assert pk is not None
    return pk


@dataclass(frozen=True)
class Signature:
    r: int
    s: int
    z: int  # the message hash reduced mod q


def sign(d: int, z: int, k: int, c: type[P256] = P256) -> Signature:
    """ECDSA with a caller-chosen nonce k, so a test can inject a biased one."""
    point = scalar_mult(k, (c.gx, c.gy), c)
    assert point is not None
    r = point[0] % c.q
    s = _inv(k, c.q) * (z + r * d) % c.q
    return Signature(r, s, z % c.q)


def _lll(basis: list[list[Fraction]], delta: Fraction = Fraction(99, 100)) -> list[list[Fraction]]:
    """Exact rational LLL reduction (Lenstra–Lenstra–Lovász 1982)."""
    b = [row[:] for row in basis]
    n = len(b)

    def dot(u: list[Fraction], v: list[Fraction]) -> Fraction:
        return sum((x * y for x, y in zip(u, v)), Fraction(0))

    def gram_schmidt() -> tuple[list[list[Fraction]], list[list[Fraction]]]:
        bstar: list[list[Fraction]] = []
        mu = [[Fraction(0)] * n for _ in range(n)]
        for i in range(n):
            vec = b[i][:]
            for j in range(i):
                mu[i][j] = dot(b[i], bstar[j]) / dot(bstar[j], bstar[j])
                vec = [vk - mu[i][j] * bj for vk, bj in zip(vec, bstar[j])]
            bstar.append(vec)
        return bstar, mu

    bstar, mu = gram_schmidt()
    k = 1
    while k < n:
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > Fraction(1, 2):
                r = round(mu[k][j])
                b[k] = [bk - r * bj for bk, bj in zip(b[k], b[j])]
                bstar, mu = gram_schmidt()
        if dot(bstar[k], bstar[k]) >= (delta - mu[k][k - 1] ** 2) * dot(bstar[k - 1], bstar[k - 1]):
            k += 1
        else:
            b[k], b[k - 1] = b[k - 1], b[k]
            bstar, mu = gram_schmidt()
            k = max(k - 1, 1)
    return b


def recover_private_key(sigs: list[Signature], msb_zero_bits: int,
                        c: type[P256] = P256) -> int | None:
    """Recover the ECDSA private key from signatures whose nonces have `msb_zero_bits` high bits
    zero (so each k < 2^(n_bits - msb_zero_bits)). Returns the key, or None if the lattice did not
    yield it. The caller verifies the result against the public key."""
    m = len(sigs)
    if m < 2:
        return None
    bound = 1 << (c.n_bits - msb_zero_bits)  # upper bound on every nonce
    t, u = [], []
    for sg in sigs:
        sinv = _inv(sg.s, c.q)
        t.append(sg.r * sinv % c.q)        # k = u + t*d (mod q)
        u.append(sg.z * sinv % c.q)
    dim = m + 2
    basis = [[Fraction(0)] * dim for _ in range(dim)]
    for i in range(m):
        basis[i][i] = Fraction(c.q)
    for i in range(m):
        basis[m][i] = Fraction(t[i])
        basis[m + 1][i] = Fraction(u[i])
    basis[m][m] = Fraction(bound, c.q)
    basis[m + 1][m + 1] = Fraction(bound)
    reduced = _lll(basis)

    def consistent(d: int) -> bool:
        # the key is correct iff every reconstructed nonce respects the observed bias
        return d != 0 and all((u[i] + t[i] * d) % c.q < bound for i in range(m))

    for row in reduced:
        if row[m] == 0:
            continue
        value = row[m] / basis[m][m]  # == ± d when the row is the target short vector
        if value.denominator != 1:
            continue
        for cand in (int(value) % c.q, int(-value) % c.q):
            if consistent(cand):
                return cand
    return None
