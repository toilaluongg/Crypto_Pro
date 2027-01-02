"""Short Weierstrass curves. Only the attacks use this; the checks use the cryptography package."""

from __future__ import annotations

from dataclasses import dataclass

Point = tuple[int, int] | None


@dataclass(frozen=True)
class Curve:
    name: str
    p: int
    a: int
    b: int
    n: int
    g: tuple[int, int]

    def contains(self, point: Point) -> bool:
        if point is None:
            return False
        x, y = point
        return (
            0 <= x < self.p
            and 0 <= y < self.p
            and (y * y - x**3 - self.a * x - self.b) % self.p == 0
        )

    def add(self, p: Point, q: Point) -> Point:
        if p is None or q is None:
            return q if p is None else p
        (x1, y1), (x2, y2) = p, q
        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None
        if p == q:
            slope = (3 * x1 * x1 + self.a) * pow(2 * y1, -1, self.p)
        else:
            slope = (y2 - y1) * pow(x2 - x1, -1, self.p)
        x = (slope * slope - x1 - x2) % self.p
        return x, (slope * (x1 - x) - y1) % self.p

    def mul(self, k: int, point: Point) -> Point:
        out: Point = None
        k %= self.n
        while k:
            if k & 1:
                out = self.add(out, point)
            point = self.add(point, point)
            k >>= 1
        return out

    def decode(self, data: bytes) -> Point:
        """SEC 1 point, compressed or not. None when it is not a point of this curve."""
        size = (self.p.bit_length() + 7) // 8
        if len(data) == 2 * size + 1 and data[0] == 4:
            point = int.from_bytes(data[1 : size + 1]), int.from_bytes(data[size + 1 :])
        elif len(data) == size + 1 and data[0] in (2, 3) and self.p % 4 == 3:
            x = int.from_bytes(data[1:])
            y = pow(x**3 + self.a * x + self.b, (self.p + 1) // 4, self.p)
            point = x, y if y % 2 == data[0] % 2 else self.p - y
        else:
            return None
        return point if self.contains(point) else None

    def encode(self, point: Point, compressed: bool = False) -> bytes:
        assert point is not None
        size = (self.p.bit_length() + 7) // 8
        x, y = point
        if compressed:
            return bytes([2 + y % 2]) + x.to_bytes(size)
        return b"\4" + x.to_bytes(size) + y.to_bytes(size)


def _curve(name: str, p: str, a: int, b: str, n: str, gx: str, gy: str) -> Curve:
    prime = int(p, 16)
    return Curve(name, prime, a % prime, int(b, 16), int(n, 16), (int(gx, 16), int(gy, 16)))


CURVES = [
    _curve(
        "P-256",
        "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        -3,
        "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
    ),
    _curve(
        "secp256k1",
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
        0,
        "7",
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
    ),
    _curve(
        "P-384",
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe"
        "ffffffff0000000000000000ffffffff",
        -3,
        "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875a"
        "c656398d8a2ed19d2a85c8edd3ec2aef",
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
        "581a0db248b0a77aecec196accc52973",
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38"
        "5502f25dbf55296c3a545e3872760ab7",
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0"
        "0a60b1ce1d7e819d7a431d7c90ea0e5f",
    ),
]


def curves_of(public_key: bytes) -> list[tuple[Curve, tuple[int, int]]]:
    """Curves that contain this public key: one for a full point, maybe two for a compressed one."""
    return [(c, point) for c in CURVES if (point := c.decode(public_key)) is not None]
