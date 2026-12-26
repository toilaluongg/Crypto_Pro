"""Certificates, certificate requests and revocation lists found in an upload.

Each check is one step of path validation (RFC 5280): does the issuer in the bundle really sign it,
may that issuer sign, is it in date, is it revoked, and does the leaf say what it is for. A missing
issuer is only noted: the bundle need not contain it.
"""

from __future__ import annotations

import math
import re
import warnings
from dataclasses import dataclass
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID as Eku

PEM = re.compile(rb"-----BEGIN (CERTIFICATE|CERTIFICATE REQUEST|NEW CERTIFICATE REQUEST|X509 CRL|"
                 rb"(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|(?:RSA )?PUBLIC KEY)-----.+?"
                 rb"-----END \1-----", re.DOTALL)
SSH_RSA = re.compile(rb"(?m)\bssh-rsa AAAA[0-9A-Za-z+/]+={0,3}")
FERMAT_STEPS = 1_000
SMALL_PRIMES_BOUND = 1 << 16
MAX_KEYS = 20_000
SMALL_EXPONENT = 257
MAX_OBJECTS = 2000
LONG_LEAF = timedelta(days=825)


@dataclass(frozen=True)
class Risk:
    reason: str
    path: str
    line: int
    subject: str
    detail: str


@dataclass
class _Item:
    path: str
    line: int
    cert: x509.Certificate


def _extension(cert: x509.Certificate, kind: type) -> object | None:
    try:
        return cert.extensions.get_extension_for_class(kind).value
    except (x509.ExtensionNotFound, ValueError, x509.DuplicateExtension):
        return None


def _is_ca(cert: x509.Certificate) -> bool:
    basic = _extension(cert, x509.BasicConstraints)
    return bool(basic and basic.ca)


def _signed_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool | None:
    try:
        cert.verify_directly_issued_by(issuer)
        return True
    except InvalidSignature:
        return False
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return None


def _name(cert: x509.Certificate) -> str:
    return cert.subject.rfc4514_string()[:120] or "(không có subject)"


def read(files: list[tuple[str, bytes]]) -> tuple[list[_Item], list, list, list, list]:
    certs, requests, lists, keys, publics = [], [], [], [], []
    for path, data in files:
        blocks = [(m[1], m[0], data[:m.start()].count(b"\n") + 1) for m in PEM.finditer(data)]
        blocks += [(b"SSH", m[0], data[:m.start()].count(b"\n") + 1) for m in SSH_RSA.finditer(data)]
        if not blocks and data[:1] == b"\x30":
            blocks = [(b"DER", data, 1)]
        for kind, block, line in blocks[:MAX_OBJECTS]:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    if kind == b"CERTIFICATE":
                        certs.append(_Item(path, line, x509.load_pem_x509_certificate(block)))
                    elif kind == b"DER":
                        certs.append(_Item(path, line, x509.load_der_x509_certificate(block)))
                    elif kind.endswith(b"REQUEST"):
                        requests.append((path, line, x509.load_pem_x509_csr(block)))
                    elif kind == b"X509 CRL":
                        lists.append((path, line, x509.load_pem_x509_crl(block)))
                    elif kind == b"SSH":
                        publics.append((path, line, serialization.load_ssh_public_key(block)))
                    elif kind.endswith(b"PUBLIC KEY"):
                        publics.append((path, line, serialization.load_pem_public_key(block)))
                    else:
                        keys.append((path, line, block))
            except (ValueError, TypeError, UnsupportedAlgorithm):
                continue
    return certs, requests, lists, keys, publics


def _leaf(item: _Item) -> list[tuple[str, str]]:
    cert, out = item.cert, []
    usage = _extension(cert, x509.ExtendedKeyUsage)
    names = _extension(cert, x509.SubjectAlternativeName)
    server = usage is not None and Eku.SERVER_AUTH in usage
    if server and names is None:
        out.append(("CERT_SERVER_WITHOUT_SAN", "Client hiện đại bỏ qua CN"))
    if usage is not None and Eku.ANY_EXTENDED_KEY_USAGE in usage:
        out.append(("CERT_ANY_PURPOSE", "anyExtendedKeyUsage"))
    if server and cert.not_valid_after_utc - cert.not_valid_before_utc > LONG_LEAF:
        days = (cert.not_valid_after_utc - cert.not_valid_before_utc).days
        out.append(("CERT_LEAF_LIFETIME_LONG", f"{days} ngày"))
    return out


def audit(files: list[tuple[str, bytes]], now: datetime) -> list[Risk]:
    certs, requests, lists, keys, publics = read(files)
    found: list[Risk] = []

    def add(item: _Item, reason: str, detail: str) -> None:
        found.append(Risk(reason, item.path, item.line, _name(item.cert), detail))

    by_subject: dict[bytes, list[_Item]] = {}
    for item in certs:
        by_subject.setdefault(item.cert.subject.public_bytes(), []).append(item)
    for item in certs:
        cert = item.cert
        if cert.not_valid_after_utc < now:
            add(item, "CERT_EXPIRED", f"hết hạn {cert.not_valid_after_utc:%Y-%m-%d}")
        elif cert.not_valid_before_utc > now:
            add(item, "CERT_NOT_YET_VALID", f"từ {cert.not_valid_before_utc:%Y-%m-%d}")
        algorithm = cert.signature_hash_algorithm
        self_issued = cert.issuer == cert.subject
        if algorithm and algorithm.name in ("md5", "sha1") and not self_issued:
            add(item, "CERT_SIGNATURE_HASH_WEAK", algorithm.name)
        key = cert.public_key() if _readable(cert) else None
        if isinstance(key, rsa.RSAPublicKey) and key.key_size < 2048:
            add(item, "CERT_RSA_KEY_SHORT", f"{key.key_size} bit")
        elif isinstance(key, ec.EllipticCurvePublicKey) and key.curve.key_size < 224:
            add(item, "CERT_EC_KEY_SHORT", key.curve.name)
        issuers = [] if self_issued else by_subject.get(cert.issuer.public_bytes(), [])
        signers = [i for i in issuers if _signed_by(cert, i.cert)]
        if signers and not any(_is_ca(i.cert) for i in signers):
            add(item, "CERT_ISSUED_BY_NON_CA", _name(signers[0].cert))
        elif issuers and not signers and all(_signed_by(cert, i.cert) is False for i in issuers):
            add(item, "CERT_SIGNATURE_DOES_NOT_MATCH_ISSUER", _name(issuers[0].cert))
        if not _is_ca(cert):
            for reason, detail in _leaf(item):
                add(item, reason, detail)
        for _, _, crl in lists:
            if crl.issuer == cert.issuer and crl.get_revoked_certificate_by_serial_number(
                    cert.serial_number) and any(
                        crl.is_signature_valid(i.cert.public_key()) for i in issuers
                        if _readable(i.cert)):
                add(item, "CERT_REVOKED", f"CRL {crl.last_update_utc:%Y-%m-%d}")
    for path, line, crl in lists:
        if crl.next_update_utc and crl.next_update_utc < now:
            found.append(Risk("CRL_OUT_OF_DATE", path, line, crl.issuer.rfc4514_string()[:120],
                              f"nextUpdate {crl.next_update_utc:%Y-%m-%d}"))
    for path, line, csr in requests:
        try:
            basic = csr.extensions.get_extension_for_class(x509.BasicConstraints).value
        except (x509.ExtensionNotFound, ValueError):
            basic = None
        if basic and basic.ca:
            found.append(Risk("CSR_ASKS_FOR_CA", path, line, csr.subject.rfc4514_string()[:120],
                              "CA:TRUE do người xin tự ghi"))
    for path, line, block in keys:
        if b"ENCRYPTED" not in block and b"OPENSSH" not in block[:40]:
            found.append(Risk("PRIVATE_KEY_FILE_UNENCRYPTED", path, line, "private key",
                              "PEM không có mật khẩu"))
    moduli = [(i.path, i.line, _name(i.cert), k) for i in certs
              if _readable(i.cert) and isinstance(k := i.cert.public_key(), rsa.RSAPublicKey)]
    moduli += [(p, n, "CSR " + c.subject.rfc4514_string()[:100], k) for p, n, c in requests
               if isinstance(k := _csr_key(c), rsa.RSAPublicKey)]
    moduli += [(p, n, "public key", k) for p, n, k in publics if isinstance(k, rsa.RSAPublicKey)]
    found += rsa_weaknesses(moduli[:MAX_KEYS])
    return sorted(set(found), key=lambda x: (x.path, x.line, x.reason))


def _csr_key(csr: x509.CertificateSigningRequest) -> object | None:
    try:
        return csr.public_key()
    except (ValueError, UnsupportedAlgorithm):
        return None


def _primes(bound: int) -> list[int]:
    sieve = bytearray([1]) * bound
    sieve[:2] = b"\0\0"
    for i in range(2, math.isqrt(bound) + 1):
        if sieve[i]:
            sieve[i * i :: i] = bytearray(len(sieve[i * i :: i]))
    return [i for i in range(bound) if sieve[i]]


SMALL_PRODUCT = math.prod(_primes(SMALL_PRIMES_BOUND))


def _fermat(n: int) -> int | None:
    """A factor when the two primes are close (|p - q| small); FIPS 186-5 B.3.1 forbids that."""
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(FERMAT_STEPS):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b if 1 < a - b < n else None
        a += 1
    return None


def _shared(moduli: list[int]) -> dict[int, int]:
    """Batch GCD (Heninger et al., USENIX Security 2012): a factor of every modulus that shares a
    prime with another one in the set."""
    if len(moduli) < 2:
        return {}
    tree = [moduli]
    while len(tree[-1]) > 1:
        level = tree[-1]
        tree.append([math.prod(level[i : i + 2]) for i in range(0, len(level), 2)])
    rests = tree.pop()
    while tree:
        level = tree.pop()
        rests = [rests[i // 2] % (x * x) for i, x in enumerate(level)]
    found = {}
    for n, r in zip(moduli, rests, strict=True):
        g = math.gcd(r // n, n)
        if g == n:  # both primes are shared: find one of them pair by pair
            g = next((d for m in moduli if m != n and 1 < (d := math.gcd(n, m)) < n), 1)
        if 1 < g < n:
            found[n] = g
    return found


def rsa_weaknesses(keys: list[tuple[str, int, str, rsa.RSAPublicKey]]) -> list[Risk]:
    """Proof only: a factor that divides the modulus. The factor itself is never stored."""
    found: list[Risk] = []
    numbers = [k.public_numbers() for *_, k in keys]
    distinct = sorted({x.n for x in numbers})
    shared = _shared(distinct)
    for (path, line, subject, _), nums in zip(keys, numbers, strict=True):
        n, e = nums.n, nums.e
        factor, how = None, ""
        if (g := math.gcd(n, SMALL_PRODUCT)) > 1 and g < n:
            factor, how = g, "có thừa số nhỏ hơn 2^16"
        elif n in shared:
            factor, how = shared[n], "chung một số nguyên tố với khóa khác trong bộ tệp"
        elif (p := _fermat(n)) is not None:
            factor, how = p, "hai số nguyên tố quá gần nhau (Fermat)"
        if factor and n % factor == 0:
            found.append(Risk("RSA_MODULUS_FACTORED", path, line, subject,
                              f"{n.bit_length()} bit: {how}; đã kiểm tra p·q = n"))
        if e == 1 or e % 2 == 0:
            found.append(Risk("RSA_EXPONENT_INVALID", path, line, subject, f"e = {e}"))
        elif e <= SMALL_EXPONENT:  # Håstad and Coppersmith need a small e such as 3, 5 or 17
            found.append(Risk("RSA_EXPONENT_SMALL", path, line, subject, f"e = {e}"))
    return found


def _readable(cert: x509.Certificate) -> bool:
    try:
        cert.public_key()
    except (ValueError, UnsupportedAlgorithm):
        return False
    return True
