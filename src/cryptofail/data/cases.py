"""One generator per failure. Each builds a case that has the failure, or its near miss: the same
fields from a system that did the same job correctly.

`hard` asks for sizes, curves and lengths that the training data never has.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import random
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import gmpy2
from cryptography import x509
from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.x509.oid import ExtendedKeyUsageOID as Purpose
from cryptography.x509.oid import NameOID

from ..attacks.hashes import HMACS, b64url, glue_padding, merkle_root, weak_secrets
from ..attacks.rsa import encoded_messages
from ..curves import CURVES
from . import texts

Value = int | bytes | str


@dataclass
class Case:
    """Values by role. `rows` are records, `lists` are columns that are not records."""

    failure: str
    fails: bool
    single: dict[str, Value] = field(default_factory=dict)
    rows: list[dict[str, Value]] = field(default_factory=list)
    lists: dict[str, list[Value]] = field(default_factory=dict)
    algorithm: str = ""


GENERATORS: dict[str, Callable[..., Case]] = {}


def generator(function: Callable[..., Case]) -> Callable[..., Case]:
    GENERATORS[function.__name__] = function
    return function


def make(
    failure: str, rng: random.Random, fails: bool, hard: bool = False, test: bool = False
) -> Case:
    case = GENERATORS[failure](rng, fails, hard, test)
    case.failure, case.fails = failure, fails
    return case


def _case(single=None, rows=None, lists=None, algorithm="") -> Case:
    return Case("", False, single or {}, rows or [], lists or {}, algorithm)


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=False))


def _prime(rng: random.Random, bits: int) -> int:
    """A random prime with its two top bits set, so that products have full length."""
    while True:
        p = int(gmpy2.next_prime(rng.getrandbits(bits) | 3 << bits - 2))
        if p.bit_length() == bits:
            return p


# --- weeks 1-3 ------------------------------------------------------------------------------------


@generator
def vigenere(rng, fails, hard, test):
    text = texts.message(rng, test, 420 if hard else 260)
    size = rng.randrange(11, 15) if hard else rng.randrange(3, 10)
    size = size if fails else len(text)
    key, out, i = [rng.randrange(1, 26) for _ in range(size)], [], 0
    for c in text:
        if c.isalpha():
            base = 65 if c.isupper() else 97
            c, i = chr((ord(c) - base + key[i % size]) % 26 + base), i + 1
        out.append(c)
    return _case({"text": "".join(out)})


@generator
def repeating_xor(rng, fails, hard, test):
    text = texts.message(rng, test, 420 if hard else 200).encode()
    size = (rng.randrange(17, 25) if hard else rng.randrange(3, 13)) if fails else len(text)
    key = rng.randbytes(size)
    return _case({"ct": bytes(b ^ key[i % size] for i, b in enumerate(text))}, algorithm="XOR")


@generator
def keystream_reuse(rng, fails, hard, test):
    count = rng.randrange(6, 9) if hard else rng.randrange(2, 5)
    plain = [texts.sentence(rng, test).encode() for _ in range(count)]
    key, name = rng.randbytes(32), rng.choice(["AES-CTR", "ChaCha20"])
    size = 16 if name == "AES-CTR" else 12
    nonces = [rng.randbytes(size) for _ in plain]
    if fails:
        i, j = rng.sample(range(count), 2)
        nonces[j] = nonces[i]
    else:
        i = rng.randrange(count)
    rows = []
    for nonce, p in zip(nonces, plain, strict=True):
        cipher = algorithms.ChaCha20(key, bytes(4) + nonce) if size == 12 else algorithms.AES(key)
        mode = None if size == 12 else modes.CTR(nonce)
        rows.append({"nonce": nonce, "ct": Cipher(cipher, mode).encryptor().update(p)})
    return _case({"pt": plain[i]}, rows, algorithm=name)


@generator
def rc4_bias(rng, fails, hard, test):
    count, plain = 18000 if hard else 20000, rng.randrange(256)
    if fails:
        out = bytes(
            Cipher(ARC4(rng.randbytes(16)), None).encryptor().update(bytes(2))[1] ^ plain
            for _ in range(count)
        )
    else:
        out = rng.randbytes(count)
    return _case({"second_bytes": out}, algorithm="RC4" if fails else "ChaCha20")


# --- weeks 4-5 ------------------------------------------------------------------------------------


@generator
def ecb_pattern(rng, fails, hard, test):
    size = 8 if hard else 16
    block, count = texts.message(rng, test, size)[:size].encode(), rng.randrange(4, 9)
    plain = [rng.randbytes(size) for _ in range(count)]
    for i in rng.sample(range(count), rng.randrange(2, 4)):
        plain[i] = block
    data = b"".join(plain)
    if hard:
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES

        cipher = TripleDES(rng.randbytes(24))
    else:
        cipher = algorithms.AES(rng.randbytes(16))
    mode = modes.ECB() if fails else modes.CBC(rng.randbytes(size))
    return _case(
        {"ct": Cipher(cipher, mode).encryptor().update(data)},
        algorithm="3DES" if hard else "AES-128",
    )


@generator
def cbc_iv_reuse(rng, fails, hard, test):
    count = rng.randrange(6, 9) if hard else rng.randrange(2, 5)
    start = texts.record(rng, test).encode().ljust(16, b" ")[:16]
    ivs = [rng.randbytes(16) for _ in range(count)]
    key = rng.randbytes(16)
    if fails:
        i, j = rng.sample(range(count), 2)
        ivs[i] = ivs[j]
    rows = []
    for iv in ivs:
        data = start + texts.sentence(rng, test).encode()
        pad = 16 - len(data) % 16
        sealed = (
            Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor().update(data + bytes([pad]) * pad)
        )
        rows.append({"iv": iv, "ct": sealed})
    return _case(rows=rows, algorithm="AES-128-CBC")


def _aead(rng, fails, hard, test, maker, name):
    count = rng.randrange(7, 10) if hard else rng.randrange(3, 6)
    nonces, keys = [rng.randbytes(12) for _ in range(count)], [rng.randbytes(32)] * count
    ids = ["k1"] * count
    chosen = rng.sample(range(count), 3)
    if fails or rng.random() < 0.5:
        for i in chosen:
            nonces[i] = nonces[chosen[0]]
        if not fails:  # the same nonce under different keys is fine
            keys, ids = [rng.randbytes(32) for _ in keys], [f"k{i + 1}" for i in range(count)]
    header = texts.record(rng, test).encode() if rng.random() < 0.4 else None
    rows = []
    for nonce, key, kid in zip(nonces, keys, ids, strict=True):
        text = (texts.message(rng, test, 200) if hard else texts.record(rng, test)).encode()
        sealed = maker(key).encrypt(nonce, text, header)
        rows.append({"keyid": kid, "nonce": nonce, "ct": sealed[:-16], "tag": sealed[-16:]})
    return _case({"aad": header} if header else {}, rows, algorithm=name)


@generator
def gcm_nonce_reuse(rng, fails, hard, test):
    return _aead(rng, fails, hard, test, AESGCM, "AES-256-GCM")


@generator
def chacha_nonce_reuse(rng, fails, hard, test):
    return _aead(rng, fails, hard, test, ChaCha20Poly1305, "ChaCha20-Poly1305")


@generator
def padding_oracle(rng, fails, hard, test):
    size = 8 if hard else 16
    plain = bytearray(texts.record(rng, test).encode().ljust(size, b" ")[:size])
    pad = rng.randrange(1, 6)
    plain[size - pad :] = bytes([pad]) * pad
    iv, target, middle = rng.randbytes(size), rng.randbytes(size), None
    middle = _xor(iv, plain)
    good, bad = rng.choice(
        [("bad_mac", "bad_padding"), ("500", "400"), ("mac error", "padding error")]
        if not test
        else [("invalid signature", "invalid padding"), ("403", "422")]
    )
    rows = []
    for length in range(1, size + 1):
        tail = bytes(b ^ length for b in middle[size - length :])
        fixed = tail[1:]
        for _ in range(rng.randrange(1, 3)):  # some of the failed guesses before the hit
            while True:
                wrong = rng.randbytes(size - length) + rng.randbytes(1) + fixed
                last = _xor(wrong, middle)
                if not (1 <= last[-1] <= size and last.endswith(bytes([last[-1]]) * last[-1])):
                    break
            rows.append({"query": wrong, "status": bad})
        while True:
            head = rng.randbytes(size - length)
            last = _xor(head + tail, middle)
            if last.endswith(bytes([length]) * length) and (
                length == size or last[size - length - 1] != length
            ):
                break
        rows.append({"query": head + tail, "status": good})
    if not fails:  # the server gives one answer, whatever went wrong
        for row in rows:
            row["status"] = bad if bad.isdigit() else "decrypt_failed"
    return _case({"target": target, "iv": iv}, rows, algorithm="3DES-CBC" if hard else "AES-CBC")


# --- week 6 ---------------------------------------------------------------------------------------


def _rsa_bits(rng, hard):
    return rng.choice([1536, 3072]) if hard else rng.choice([1024, 2048])


def _rsa_key(rng, bits, e=65537):
    while True:
        p, q = _prime(rng, bits // 2), _prime(rng, bits // 2)
        if p != q and gmpy2.gcd(e, (p - 1) * (q - 1)) == 1:
            return p, q


@generator
def rsa_close_primes(rng, fails, hard, test):
    bits = _rsa_bits(rng, hard)
    p, q = _rsa_key(rng, bits)
    if fails:
        q = int(gmpy2.next_prime(p + rng.getrandbits(bits // 4 + 2)))
    return _case({"n": p * q, "e": 65537}, algorithm="RSA")


@generator
def rsa_shared_prime(rng, fails, hard, test):
    bits, count = _rsa_bits(rng, hard), rng.randrange(6, 9) if hard else rng.randrange(2, 6)
    pairs = [list(_rsa_key(rng, bits)) for _ in range(count)]
    if fails:
        i, j = rng.sample(range(count), 2)
        pairs[i][0] = pairs[j][0]
    return _case(rows=[{"n": p * q, "e": 65537} for p, q in pairs], algorithm="RSA")


@generator
def rsa_common_modulus(rng, fails, hard, test):
    bits = _rsa_bits(rng, hard)
    exponents = rng.sample(
        [257, 641, 769, 7681, 12289] if hard else [3, 5, 7, 11, 13, 17, 257, 65537], 2
    )
    p, q = _rsa_key(rng, bits)
    m = int.from_bytes(texts.sentence(rng, test).encode().ljust(bits // 8 - 1, b"."))
    rows = []
    for e in exponents:
        if not fails:
            p, q = _rsa_key(rng, bits)
        n = p * q
        rows.append({"n": n, "e": e, "c": pow(m, e, n)})
    return _case(rows=rows, algorithm="RSA")


@generator
def rsa_small_e(rng, fails, hard, test):
    bits, e = _rsa_bits(rng, hard), 5 if hard else 3
    count = rng.choice([1, e])
    rows, text = [], texts.sentence(rng, test).encode()
    m = int.from_bytes(text[: bits // 8 // e - 1] if count == 1 else text[: bits // 8 - 1])
    for _ in range(count):
        p, q = _rsa_key(rng, bits, e)
        sent = m if fails else rng.getrandbits(bits - 2)  # random padding fills the block
        rows.append({"n": p * q, "e": e, "c": pow(sent, e, p * q)})
    return _case(rows[0]) if count == 1 else _case(rows=rows, algorithm="RSA")


@generator
def rsa_small_d(rng, fails, hard, test):
    bits = _rsa_bits(rng, hard)
    p, q = _rsa_key(rng, bits)
    phi = (p - 1) * (q - 1)
    while True:
        d = rng.getrandbits(bits // 4 - (4 if hard else rng.randrange(6, 40))) | 1
        if not fails:
            d = rng.getrandbits(bits - 2) | 1
        if d > 3 and gmpy2.gcd(d, phi) == 1:
            return _case({"n": p * q, "e": pow(d, -1, phi)}, algorithm="RSA")


@generator
def rsa_crt_fault(rng, fails, hard, test):
    bits = _rsa_bits(rng, hard)
    p, q = _rsa_key(rng, bits)
    n, d = p * q, pow(65537, -1, (p - 1) * (q - 1))
    rows = []
    broken = rng.randrange(3)
    for i in range(rng.randrange(broken + 1, 4)):
        msg = texts.record(rng, test).encode()
        block = encoded_messages(msg, bits // 8)[3 if hard else 1]
        s = pow(block, d, n)
        if fails and i == broken:  # the half modulo q went wrong
            sp, sq = s % p, s % q ^ 1 << rng.randrange(bits // 2 - 2)
            s = sp + p * ((sq - sp) * pow(p, -1, q) % q)
        rows.append({"msg": msg, "sig": s})
    return _case(
        {"n": n, "e": 65537}, rows, algorithm="RSA-PKCS1v15-" + ("SHA512" if hard else "SHA256")
    )


# --- weeks 7-8 and 14 -----------------------------------------------------------------------------


@generator
def dh_smooth_group(rng, fails, hard, test):
    bits = rng.choice([768, 1536]) if hard else rng.choice([512, 1024])
    while True:
        if fails:
            k = 2
            while k.bit_length() < bits - 16:
                k *= int(gmpy2.next_prime(rng.getrandbits(15)))
            p = k * rng.getrandbits(16) + 1
        else:
            k = 2 * _prime(rng, 256)
            p = k * rng.getrandbits(bits - 257) + 1
        if p.bit_length() >= bits - 2 and gmpy2.is_prime(p):
            break
    g = rng.choice([2, 3, 5])
    a, b = rng.randrange(2, p - 1), rng.randrange(2, p - 1)
    return _case({"p": p, "g": g, "public": pow(g, a, p), "peer": pow(g, b, p)}, algorithm="DH")


# safe primes, made once with openssl prime -generate -safe
SAFE_PRIMES: list[int] = []


def _safe_prime(rng, hard):
    if not SAFE_PRIMES:
        from importlib.resources import files

        SAFE_PRIMES.extend(
            int(x, 16) for x in files(__package__).joinpath("safe_primes.txt").read_text().split()
        )
    pool = [p for p in SAFE_PRIMES if (p.bit_length() > 1024) == hard]
    return rng.choice(pool)


@generator
def elgamal_k_reuse(rng, fails, hard, test):
    p, g = _safe_prime(rng, hard), rng.choice([2, 3, 5])
    x = rng.randrange(2, p - 1)
    count = rng.randrange(6, 9) if hard else rng.randrange(2, 5)

    def nonce():
        while gmpy2.gcd(k := rng.randrange(3, p - 1), p - 1) != 1:
            pass
        return k

    ks = [nonce() for _ in range(count)]
    if fails:
        i, j = rng.sample(range(count), 2)
        ks[i] = ks[j]
    rows = []
    for k in ks:
        h = int.from_bytes(hashlib.sha256(texts.record(rng, test).encode()).digest())
        r = pow(g, k, p)
        rows.append({"r": r, "s": (h - x * r) * pow(k, -1, p - 1) % (p - 1), "h": h})
    return _case({"p": p, "g": g, "y": pow(g, x, p)}, rows, algorithm="ElGamal")


def _ecdsa(rng, hard, test, ks, curve, same_message=False):
    d = rng.randrange(1, curve.n)
    public = curve.encode(curve.mul(d, curve.g), compressed=rng.random() < 0.3)
    hash_, use_msg = (
        (hashlib.sha384 if curve.name == "P-384" else hashlib.sha256),
        rng.random() < 0.3,
    )
    rows, text = [], texts.record(rng, test).encode()
    for k in ks:
        msg = text if same_message else texts.record(rng, test).encode()
        digest = hash_(msg).digest()
        r = curve.mul(k, curve.g)[0] % curve.n
        s = pow(k, -1, curve.n) * (int.from_bytes(digest) + r * d) % curve.n
        rows.append({"r": r, "s": s, **({"msg": msg} if use_msg else {"z": digest})})
    return _case({"public": public}, rows, algorithm="ECDSA")


def _curve(rng, hard):
    return CURVES[2] if hard else rng.choice(CURVES[:2])


@generator
def ecdsa_k_reuse(rng, fails, hard, test):
    curve, count = _curve(rng, hard), rng.randrange(6, 9) if hard else rng.randrange(2, 5)
    ks = [rng.randrange(1, curve.n) for _ in range(count)]
    if fails:
        i, j = rng.sample(range(count), 2)
        ks[i] = ks[j]
    return _ecdsa(rng, hard, test, ks, curve)


@generator
def ecdsa_k_biased(rng, fails, hard, test):
    curve, count = CURVES[0] if hard else _curve(rng, False), 10 if hard else rng.randrange(4, 7)
    bits = 256 if not fails else 224 if hard else rng.choice([128, 160, 192])
    if bits == 192:
        count = 6
    return _ecdsa(
        rng, hard, test, [rng.randrange(2, min(curve.n, 1 << bits)) for _ in range(count)], curve
    )


@generator
def ecdsa_malleable(rng, fails, hard, test):
    curve = _curve(rng, hard)
    case = _ecdsa(rng, hard, test, [rng.randrange(1, curve.n) for _ in range(2)], curve, True)
    if fails:
        first = case.rows[0]
        case.rows[1] = {**first, "s": curve.n - first["s"]}
    for row in case.rows:
        row["status"] = "accepted"
    return case


# --- weeks 9-10 -----------------------------------------------------------------------------------


@generator
def length_extension(rng, fails, hard, test):
    name = rng.choice(["sha1", "sha512"]) if hard else rng.choice(["sha256", "md5"])
    key = rng.randbytes(rng.randrange(17, 48) if hard else rng.choice([8, 16, 24, 32]))
    size = hashlib.new(name).digest_size
    first = texts.record(rng, test).encode()
    longer = (
        first
        + glue_padding(len(key) + len(first), size)
        + rng.choice(
            [b"&role=admin", b"&amount=999999", b"&limit=0"]
            if not test
            else [b":root", b"&is_admin=1"]
        )
    )
    msgs = [texts.record(rng, test).encode() for _ in range(rng.randrange(0, 3))] + [first, longer]

    def tag(m):
        return hashlib.new(name, key + m).digest() if fails else hmac.digest(key, m, name)

    return _case(rows=[{"msg": m, "tag": tag(m)} for m in msgs], algorithm=name.upper())


@generator
def crc_as_mac(rng, fails, hard, test):
    key, count = rng.randbytes(16), rng.randrange(7, 10) if hard else rng.randrange(2, 6)
    rows = []
    for _ in range(count):
        msg = (texts.message(rng, test, 160) if hard else texts.record(rng, test)).encode()
        rows.append(
            {
                "msg": msg,
                "tag": zlib.crc32(msg).to_bytes(4)
                if fails
                else hmac.digest(key, msg, "sha256")[:4],
            }
        )
    return _case(rows=rows)


def _token(header: dict, rng, test, sign) -> str:
    claims = {
        "sub": rng.choice(texts.NAMES).lower(),
        "role": rng.choice(["user", "admin", "staff"]),
        "exp": rng.randrange(1_767_000_000, 1_830_000_000),
    }
    signed = ".".join(
        b64url(json.dumps(x, separators=(",", ":")).encode()) for x in (header, claims)
    )
    return signed + "." + b64url(sign(signed.encode()))


def _ec_key(rng) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(rng.randrange(1, CURVES[0].n), ec.SECP256R1())


def _es256(key, rng):
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    def sign(data: bytes) -> bytes:
        r, s = decode_dss_signature(
            key.sign(data, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        )
        return r.to_bytes(32) + s.to_bytes(32)

    return sign


@generator
def jwt_alg_confusion(rng, fails, hard, test):
    key = _ec_key(rng)
    pem = (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    good = [
        {
            "token": _token({"alg": "ES256", "typ": "JWT"}, rng, test, _es256(key, rng)),
            "status": "200",
        }
        for _ in range(rng.randrange(1, 5 if hard else 3))
    ]
    yes, no = ("200", "401") if rng.random() < 0.5 else ("accepted", "rejected")
    name = "HS512" if hard else rng.choice(["HS256", "HS384"])
    if rng.random() < 0.5:
        odd = {
            "token": _token(
                {"alg": rng.choice(["None", "NONE"]) if hard else "none", "typ": "JWT"},
                rng,
                test,
                lambda _: b"",
            ),
            "status": yes if fails else no,
        }
    else:
        secret = pem.encode() if fails else rng.randbytes(32)
        odd = {
            "token": _token(
                {"alg": name, "typ": "JWT"},
                rng,
                test,
                lambda data: hmac.digest(secret, data, HMACS[name]),
            ),
            "status": yes,
        }
    for row in good:
        row["status"] = yes
    rows = [*good, odd]
    rng.shuffle(rows)
    return _case({"key": pem}, rows, algorithm="ES256")


@generator
def jwt_weak_secret(rng, fails, hard, test):
    secret = rng.choice(weak_secrets()) if fails else rng.randbytes(32)
    name = rng.choice(["HS384", "HS512"]) if hard else "HS256"
    tokens = [
        _token(
            {"alg": name, "typ": "JWT"},
            rng,
            test,
            lambda data: hmac.digest(secret, data, HMACS[name]),
        )
        for _ in range(rng.randrange(1, 4))
    ]
    return (
        _case({"token": tokens[0]})
        if len(tokens) == 1
        else _case(rows=[{"token": t} for t in tokens])
    )


# --- weeks 11-15 ----------------------------------------------------------------------------------


def _certificate(rng, name, key, issuer, issuer_key, start, days, ca, host=None, purpose=None):
    def title(text):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])

    builder = (
        x509.CertificateBuilder()
        .subject_name(title(name))
        .issuer_name(title(issuer))
        .public_key(key.public_key())
        .serial_number(rng.getrandbits(120) + 1)
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if host:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), False)
    if purpose:
        builder = builder.add_extension(x509.ExtendedKeyUsage([purpose]), False)
    cert = builder.sign(issuer_key, hashes.SHA256(), ecdsa_deterministic=True)
    return cert.public_bytes(serialization.Encoding.PEM).decode()


@generator
def cert_invalid(rng, fails, hard, test):
    code = rng.choice([7, 10, 20, 26, 62, 79]) if fails else 0
    now = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(days=rng.randrange(360))
    zone = rng.choice(
        ["example.com", "shop.vn", "uit.local", "bank.test"]
        if not test
        else ["clinic.org", "metro.vn", "lab.internal"]
    )
    host = rng.choice(["www", "api", "mail", "vpn"]) + "." + zone
    root_key, mid_key, leaf_key = (_ec_key(rng) for _ in range(3))
    old = now - timedelta(days=700)
    brand = rng.choice(["Acme", "Viet", "Delta", "Orion"] if not test else ["Nova", "Zen"])
    root = _certificate(
        rng, f"{brand} Root CA", root_key, f"{brand} Root CA", root_key, old, 3650, True
    )
    mid_name = f"{brand} Issuing CA"
    mid = _certificate(rng, mid_name, mid_key, f"{brand} Root CA", root_key, old, 1800, code != 79)
    age = rng.randrange(120, 400) if code == 10 else rng.randrange(5, 60)
    leaf = _certificate(
        rng,
        zone,
        leaf_key,
        mid_name,
        _ec_key(rng) if code == 7 else mid_key,
        now - timedelta(days=age),
        90,
        False,
        f"old.{zone}" if code == 62 else f"*.{zone}" if hard else host,
        Purpose.CLIENT_AUTH if code == 26 else Purpose.SERVER_AUTH,
    )
    single = {
        "leaf": leaf,
        "root": root,
        "host": host,
        "time": str(int(now.timestamp())) if hard else now.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    return _case(single if code == 20 else {**single, "chain": mid}, algorithm="")


@generator
def pq_cert_classical_kex(rng, fails, hard, test):
    post = (
        ["SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-256f"]
        if hard
        else ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
    )
    old, hybrid = (
        ["X25519", "secp256r1", "secp384r1"],
        ["X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM1024"],
    )
    classic = ["ecdsa_secp256r1_sha256", "ed25519", "rsa_pss_rsae_sha256"]
    rows = []
    for _ in range(rng.randrange(5, 8) if hard else rng.randrange(1, 4)):
        rows.append({"signature": rng.choice(post + classic), "group": rng.choice(hybrid)})
        if rows[-1]["signature"] in classic and rng.random() < 0.5:
            rows[-1]["group"] = rng.choice(old)
    if fails:
        rows[rng.randrange(len(rows))] = {"signature": rng.choice(post), "group": rng.choice(old)}
    for row in rows:
        row["suite"] = rng.choice(["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"])
    return _case(rows[0]) if len(rows) == 1 else _case(rows=rows, algorithm="TLS 1.3")


@generator
def merkle_duplicate(rng, fails, hard, test):
    count = rng.choice([9, 11, 13]) if hard else rng.choice([3, 5, 7])
    leaves = [rng.randbytes(32) for _ in range(count)]
    other = [*leaves, leaves[-1] if fails else rng.randbytes(32)]
    return _case({"root": merkle_root(leaves)}, lists={"first": leaves, "second": other})
