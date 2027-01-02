"""Weeks 3-5: block cipher modes, nonce reuse in the two common AEADs, and the padding oracle."""

from __future__ import annotations

from itertools import combinations

from ..numbers import GF128, PrimeField, polynomial_roots
from .common import Proof, attack, groups

POLY1305 = (1 << 130) - 5
CLAMP = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF


def _blocks(data: bytes, size: int) -> list[bytes]:
    return [data[i : i + size] for i in range(0, len(data) - size + 1, size)]


def _check_ecb(proof: Proof, ct: list[bytes]) -> bool:
    which, i, j, size = (proof.secret[k] for k in ("which", "i", "j", "size"))
    data = ct[which]
    return (
        i < j
        and len(data) % size == 0
        and data[i * size : (i + 1) * size] == data[j * size : (j + 1) * size]
        and len(set(data[i * size : (i + 1) * size])) > 1
    )


@attack("ecb_pattern", _check_ecb, ct="bytes*")
def ecb_pattern(ct: list[bytes]) -> Proof | None:
    for which, data in enumerate(ct):
        for size in (16, 8):
            if len(data) % size or len(data) < 2 * size:
                continue
            if repeated := groups(_blocks(data, size)):
                i, j = repeated[0][:2]
                return Proof(
                    f"khối {i + 1} và khối {j + 1} của bản mã giống hệt nhau ({size} byte), "
                    "nên hai khối bản rõ cũng giống nhau",
                    {"số khối lặp": str(sum(map(len, repeated)))},
                    {"which": which, "i": i, "j": j, "size": size},
                )
    return None


def _check_cbc(proof: Proof, iv: list[bytes], ct: list[bytes]) -> bool:
    i, j = proof.secret["i"], proof.secret["j"]
    size = len(iv[i])
    return (
        i != j
        and size in (8, 16)
        and iv[i] == iv[j]
        and ct[i][:size] == ct[j][:size] != b""
        and ct[i] != ct[j]
    )


@attack("cbc_iv_reuse", _check_cbc, iv="bytes*", ct="bytes*")
def cbc_iv_reuse(iv: list[bytes], ct: list[bytes]) -> Proof | None:
    for where in groups(iv):
        for i, j in combinations([w for w in where if w < len(ct)], 2):
            size = len(iv[i])
            if len(ct[i]) >= size and ct[i][:size] == ct[j][:size] and ct[i] != ct[j]:
                return Proof(
                    f"bản mã {i + 1} và {j + 1} cùng IV và cùng khối đầu: "
                    "hai bản tin bắt đầu giống nhau",
                    {},
                    {"i": i, "j": j},
                )
    return None


def _pad(data: bytes) -> bytes:
    return data + bytes(-len(data) % 16)


def _aead_input(aad: bytes, ct: bytes, order: str) -> bytes:
    scale = 8 if order == "big" else 1  # GCM counts bits, Poly1305 counts bytes
    return (
        _pad(aad)
        + _pad(ct)
        + (len(aad) * scale).to_bytes(8, order)
        + (len(ct) * scale).to_bytes(8, order)
    )


def _messages(nonce: list[bytes], ct: list[bytes], tag: list[bytes], aad: list[bytes]):
    if not len(nonce) == len(ct) == len(tag) or any(len(t) != 16 for t in tag):
        return []
    if aad and len(aad) not in (1, len(ct)):
        return []
    extra = aad * len(ct) if len(aad) == 1 else aad or [b""] * len(ct)
    sets = []
    for where in groups(nonce):
        rows = {(extra[i], ct[i]): (i, extra[i], ct[i], tag[i]) for i in where}
        sets.append(list(rows.values()))
    return [rows for rows in sets if len(rows) > 1]


def _spec_ghash(h: bytes, data: bytes) -> bytes:
    """GHASH written the way SP 800-38D does it, independent of the GF128 class."""
    key, y = int.from_bytes(h), 0
    for block in _blocks(data, 16):
        x, v, z = y ^ int.from_bytes(block), key, 0
        for bit in range(127, -1, -1):
            if x >> bit & 1:
                z ^= v
            v = v >> 1 ^ (0xE1 << 120 if v & 1 else 0)
        y = z
    return y.to_bytes(16)


def _check_gcm(proof: Proof, nonce, ct, tag, aad) -> bool:
    agreed = 0
    for rows in _messages(nonce, ct, tag, aad):
        masks = {
            int.from_bytes(_spec_ghash(proof.secret["h"], _aead_input(a, c, "big")))
            ^ int.from_bytes(t)
            for _, a, c, t in rows
        }
        agreed += len(rows) - 1 if len(masks) == 1 else 0
    return agreed >= 2  # one pair gives H, every further tag had to be predicted by it


@attack("gcm_nonce_reuse", _check_gcm, nonce="bytes*", ct="bytes*", tag="bytes*", aad="msg*?")
def gcm_nonce_reuse(nonce, ct, tag, aad) -> Proof | None:
    field, votes = GF128(), {}
    for rows in _messages(nonce, ct, tag, aad):
        for (_, a1, c1, t1), (_, a2, c2, t2) in list(combinations(rows, 2))[:3]:
            one, two = (
                _blocks(_aead_input(a, c, "big"), 16)[::-1] for a, c in ((a1, c1), (a2, c2))
            )
            if len(one) > 40 or len(two) > 40:
                continue
            size = max(len(one), len(two))
            f = [field.load(t1) ^ field.load(t2)] + [
                (field.load(one[i]) if i < len(one) else 0)
                ^ (field.load(two[i]) if i < len(two) else 0)
                for i in range(size)
            ]
            for h in set(polynomial_roots(field, f)):
                votes[h] = votes.get(h, 0) + 1
                if votes[h] >= 2:
                    return Proof(
                        "tính ra khóa xác thực H từ hai bản tin cùng nonce; H đó dự đoán "
                        "đúng tag của bản tin khác, nên giả mạo được tag",
                        {"số bản tin cùng nonce": str(len(rows))},
                        {"h": field.dump(h)},
                    )
    return None


def _poly1305(r: int, data: bytes) -> int:
    acc = 0
    for block in _blocks(data, 16):
        acc = (acc + int.from_bytes(block + b"\1", "little")) * r % POLY1305
    return acc


def _check_chacha(proof: Proof, nonce, ct, tag, aad) -> bool:
    from cryptography.hazmat.primitives.poly1305 import Poly1305

    key = proof.secret["r"].to_bytes(16, "little") + proof.secret["s"].to_bytes(16, "little")
    good = 0
    for rows in _messages(nonce, ct, tag, aad):
        fits = [Poly1305.generate_tag(key, _aead_input(a, c, "little")) == t for _, a, c, t in rows]
        good = max(good, sum(fits))
    return good >= 2


@attack("chacha_nonce_reuse", _check_chacha, nonce="bytes*", ct="bytes*", tag="bytes*", aad="msg*?")
def chacha_nonce_reuse(nonce, ct, tag, aad) -> Proof | None:
    field = PrimeField(POLY1305)
    for rows in _messages(nonce, ct, tag, aad):
        (_, a1, c1, t1), (_, a2, c2, t2) = rows[:2]
        one, two = (_blocks(_aead_input(a, c, "little"), 16)[::-1] for a, c in ((a1, c1), (a2, c2)))
        if len(one) > 40 or len(two) > 40:
            continue
        gap = int.from_bytes(t1, "little") - int.from_bytes(t2, "little")
        f = [0] + [
            (
                (int.from_bytes(one[i] + b"\1", "little") if i < len(one) else 0)
                - (int.from_bytes(two[i] + b"\1", "little") if i < len(two) else 0)
            )
            % POLY1305
            for i in range(max(len(one), len(two)))
        ]
        for wrap in range(-4, 5):
            f[0] = -(gap + (wrap << 128)) % POLY1305
            for r in polynomial_roots(field, f):
                if r & ~CLAMP:
                    continue  # a real Poly1305 key has 22 bits cleared
                s = (int.from_bytes(t1, "little") - _poly1305(r, _aead_input(a1, c1, "little"))) % (
                    1 << 128
                )
                return Proof(
                    "tính ra khóa Poly1305 dùng một lần (r, s) từ hai bản tin cùng nonce; "
                    "khóa đó tạo lại đúng cả hai tag, nên giả mạo được tag",
                    {"số bản tin cùng nonce": str(len(rows))},
                    {"r": r, "s": s},
                )
    return None


def _valid_padding(block: bytes) -> bool:
    return 1 <= block[-1] <= len(block) and block.endswith(bytes([block[-1]]) * block[-1])


def _check_padding(proof: Proof, query, status, target, iv) -> bool:
    middle, good = proof.secret["middle"], proof.secret["good"]
    answers = [_valid_padding(bytes(a ^ b for a, b in zip(q, middle, strict=True))) for q in query]
    return (
        sum(answers) >= len(iv)
        and all(a == (s == good) for a, s in zip(answers, status, strict=True))
        and len(set(status)) == 2
    )


@attack(
    "padding_oracle", _check_padding, query="bytes*", status="text*", target="bytes", iv="bytes"
)
def padding_oracle(query, status, target, iv) -> Proof | None:
    size = len(iv)
    if (
        size not in (8, 16)
        or len(target) != size
        or len(query) != len(status)
        or any(len(q) != size for q in query)
    ):
        return None
    for good in sorted(set(status)):
        hits = [q for q, s in zip(query, status, strict=True) if s == good]
        known = bytearray(size)
        for pad in range(1, size + 1):
            at = size - pad
            fits = [q for q in hits if all(q[i] ^ known[i] == pad for i in range(at + 1, size))]
            if not fits:
                break
            known[at] = fits[0][at] ^ pad
        else:
            plain = bytes(a ^ b for a, b in zip(known, iv, strict=True))
            shown = sum(32 <= b < 127 for b in plain)
            return Proof(
                f"chỉ từ câu trả lời của máy chủ, khôi phục trọn khối bản rõ {size} byte; "
                "mọi câu trả lời trong bản ghi đều khớp",
                {"số truy vấn trong bản ghi": str(len(query)), "ký tự đọc được": f"{shown}/{size}"},
                {"middle": bytes(known), "good": good},
            )
    return None
