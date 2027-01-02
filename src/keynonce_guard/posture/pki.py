"""Certificates, certificate requests and revocation lists found in an upload.

Each check is one step of path validation (RFC 5280): does the issuer in the bundle really sign it,
may that issuer sign, is it in date, is it revoked, and does the leaf say what it is for. A missing
issuer is only noted: the bundle need not contain it.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
import secrets
import warnings
from dataclasses import dataclass
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID as Eku

PEM = re.compile(rb"-----BEGIN (CERTIFICATE|CERTIFICATE REQUEST|NEW CERTIFICATE REQUEST|X509 CRL|"
                 rb"(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|(?:RSA )?PUBLIC KEY|"
                 rb"(?:X9\.42 )?DH PARAMETERS)-----.+?"
                 rb"-----END \1-----", re.DOTALL)
SSH_RSA = re.compile(rb"(?m)\bssh-rsa AAAA[0-9A-Za-z+/]+={0,3}")
FERMAT_STEPS = 1_000
SMALL_PRIMES_BOUND = 1 << 16
MAX_KEYS = 20_000
SMALL_EXPONENT = 257
MAX_OBJECTS = 2000
LONG_LEAF = timedelta(days=825)
# the file name says which side presents the certificate: `server.crt`, `client-cert.pem`
ROLE_NAME = re.compile(r"(?i)(?:^|[._-])(server|client)(?:[._-]|$)")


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
                    elif kind.endswith(b"DH PARAMETERS"):
                        publics.append((path, line, _dh_numbers(block, kind.startswith(b"X9"))))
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


def _wrong_side(item: _Item) -> tuple[str, str] | None:
    """A server file whose certificate is for clients only, or the reverse (OpenSSL error 26)."""
    usage = _extension(item.cert, x509.ExtendedKeyUsage)
    sides = {m.lower() for m in ROLE_NAME.findall(item.path.replace("\\", "/").rsplit("/", 1)[-1])}
    if usage is None or len(sides) != 1 or Eku.ANY_EXTENDED_KEY_USAGE in usage:
        return None
    server, client = Eku.SERVER_AUTH in usage, Eku.CLIENT_AUTH in usage
    if sides == {"server"} and client and not server:
        return "CERT_PURPOSE_DOES_NOT_MATCH_USE", "tệp của server, EKU chỉ có clientAuth"
    if sides == {"client"} and server and not client:
        return "CERT_PURPOSE_DOES_NOT_MATCH_USE", "tệp của client, EKU chỉ có serverAuth"
    return None


def _path_too_long(cert: x509.Certificate, by_subject: dict[bytes, list[_Item]]) -> str | None:
    """The CA above whose pathLenConstraint leaves no room for this CA to issue anything (RFC 5280
    §4.2.1.9). Only issuers whose signature verifies count, and self-issued ones take no room."""
    seen, level, depth = {cert}, [cert], 0
    while level and depth < 8:
        depth += any(c.issuer != c.subject for c in level)
        above = [i.cert for c in level if c.issuer != c.subject
                 for i in by_subject.get(c.issuer.public_bytes(), []) if _signed_by(c, i.cert)]
        above = [c for c in dict.fromkeys(above) if c not in seen]
        limits = [getattr(_extension(c, x509.BasicConstraints), "path_length", None) for c in above]
        # every way up must be closed: a cross-signed CA may have another issuer without the limit
        if above and all(n is not None and n < depth for n in limits):
            return f"{_name(above[0])}: pathlen {limits[0]}, chứng chỉ này là CA thứ {depth} bên dưới"
        seen.update(above)
        level = above
    return None


def audit(files: list[tuple[str, bytes]], now: datetime) -> list[Risk]:
    certs, requests, lists, keys, publics = read(files)
    found: list[Risk] = []

    def add(item: _Item, reason: str, detail: str) -> None:
        found.append(Risk(reason, item.path, item.line, _name(item.cert), detail))

    by_subject: dict[bytes, list[_Item]] = {}
    for item in certs:
        by_subject.setdefault(item.cert.subject.public_bytes(), []).append(item)
    stores = _trust_stores(certs)
    for item in certs:
        cert = item.cert
        if item.path in stores:  # a list of roots to trust: only a weak root key is a weakness
            key = cert.public_key() if _readable(cert) else None
            if isinstance(key, rsa.RSAPublicKey) and key.key_size < 2048:
                add(item, "CERT_RSA_KEY_SHORT", f"{key.key_size} bit, CA gốc trong kho tin cậy")
            continue
        if cert.not_valid_after_utc < now:
            add(item, "CERT_EXPIRED", f"hết hạn {cert.not_valid_after_utc:%Y-%m-%d}")
        elif cert.not_valid_before_utc > now:
            add(item, "CERT_NOT_YET_VALID", f"từ {cert.not_valid_before_utc:%Y-%m-%d}")
        algorithm = _signature_hash(cert)
        self_issued = cert.issuer == cert.subject
        if algorithm in ("md2", "md5", "sha1") and not self_issued:
            add(item, "CERT_SIGNATURE_HASH_WEAK", algorithm)
        key = cert.public_key() if _readable(cert) else None
        if isinstance(key, rsa.RSAPublicKey) and key.key_size < 2048:
            add(item, "CERT_RSA_KEY_SHORT", f"{key.key_size} bit")
        elif isinstance(key, ec.EllipticCurvePublicKey) and key.curve.key_size < 224:
            add(item, "CERT_EC_KEY_SHORT", key.curve.name)
        # A self-signed RSA cert whose own signature fails verification is a corrupted or
        # fault-injected signature. With RSA-CRT a single faulty signature can leak a prime factor
        # (Boneh-DeMillo-Lipton 1997), so the key must be treated as compromised. Verify only.
        if self_issued and isinstance(key, rsa.RSAPublicKey) and _signed_by(cert, cert) is False:
            nums = key.public_numbers()
            em = _pkcs1v15_em(cert, nums.n)
            factor = None if em is None else _crt_fault_factor(
                nums.n, nums.e, em, int.from_bytes(cert.signature, "big"))
            if factor is not None:
                add(item, "RSA_MODULUS_FACTORED",
                    f"{nums.n.bit_length()} bit: chữ ký RSA-CRT lỗi làm lộ thừa số "
                    "(Boneh–DeMillo–Lipton); đã kiểm tra p·q = n")
            else:
                add(item, "RSA_SIGNATURE_DOES_NOT_VERIFY", "tự ký nhưng chữ ký không verify")
        issuers = [] if self_issued else by_subject.get(cert.issuer.public_bytes(), [])
        signers = [i for i in issuers if _signed_by(cert, i.cert)]
        if signers and not any(_is_ca(i.cert) for i in signers):
            add(item, "CERT_ISSUED_BY_NON_CA", _name(signers[0].cert))
        elif issuers and not signers and all(_signed_by(cert, i.cert) is False for i in issuers):
            add(item, "CERT_SIGNATURE_DOES_NOT_MATCH_ISSUER", _name(issuers[0].cert))
        if _is_ca(cert) and not self_issued and (limit := _path_too_long(cert, by_subject)):
            add(item, "CERT_PATH_LENGTH_EXCEEDED", limit)
        if not _is_ca(cert):
            for reason, detail in _leaf(item):
                add(item, reason, detail)
            if wrong := _wrong_side(item):
                add(item, *wrong)
            if not self_issued and not issuers and any(
                    i is not item and _is_ca(i.cert) and i.path not in stores for i in certs):
                # CA certificates were handed in, but not the one that signed this leaf
                add(item, "CERT_ISSUER_MISSING", cert.issuer.rfc4514_string()[:120])
        for _, _, crl in lists:
            if crl.issuer == cert.issuer and crl.get_revoked_certificate_by_serial_number(
                    cert.serial_number) and any(
                        _crl_signed_by(crl, i.cert) for i in issuers if _readable(i.cert)):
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
    found += [r for p, n, k in publics if isinstance(k, DhNumbers)
              for r in dh_weaknesses(p, n, k)]
    return sorted(set(found), key=lambda x: (x.path, x.line, x.reason))


TRUST_STORE_NAMES = {"ca-bundle.crt", "ca-bundle.pem", "cacert.pem", "cacerts.pem",
                     "ca-certificates.crt", "cabundle.pem", "roots.pem", "tls-ca-bundle.pem"}


def _trust_stores(certs: list[_Item]) -> set[str]:
    """Files that are a trust store: a known name, or ten or more certificates, all self-issued CAs."""
    by_file: dict[str, list[x509.Certificate]] = {}
    for item in certs:
        by_file.setdefault(item.path, []).append(item.cert)
    return {path for path, group in by_file.items()
            if path.replace("\\", "/").rsplit("/", 1)[-1].lower() in TRUST_STORE_NAMES
            or (len(group) >= 10 and all(c.issuer == c.subject and _is_ca(c) for c in group))}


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


def _wiener(e: int, n: int) -> int | None:
    """A factor when the private exponent is small (d < n^(1/4)/3, Wiener 1990): one of the
    convergents k/d of e/n gives phi(n), and p, q are the roots of x^2 - (n - phi + 1)x + n."""
    a, b = e, n
    h0, h1, k0, k1 = 0, 1, 1, 0
    for _ in range(2 * n.bit_length()):
        if b == 0:
            return None
        q_, r = divmod(a, b)
        a, b = b, r
        h0, h1 = h1, q_ * h1 + h0
        k0, k1 = k1, q_ * k1 + k0
        k, d = h1, k1
        if k and (e * d - 1) % k == 0:
            s = n - (e * d - 1) // k + 1
            disc = s * s - 4 * n
            if disc >= 0 and (t := math.isqrt(disc)) * t == disc and (s + t) % 2 == 0:
                p = (s + t) // 2
                if 1 < p < n and n % p == 0:
                    return p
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
    exponents: dict[int, set[int]] = {}
    for x in numbers:
        exponents.setdefault(x.n, set()).add(x.e)
    for (path, line, subject, _), nums in zip(keys, numbers, strict=True):
        n, e = nums.n, nums.e
        factor, how = None, ""
        if (g := math.gcd(n, SMALL_PRODUCT)) > 1 and g < n:
            rest = n
            while (h := math.gcd(rest, SMALL_PRODUCT)) > 1:
                rest //= h
            if rest > 1 and not probably_prime(rest):  # only part of n is known: not "factored"
                found.append(Risk("RSA_MODULUS_NOT_VALID", path, line, subject,
                                  f"{n.bit_length()} bit: n chia hết cho số nhỏ hơn 2^16"))
            else:
                factor, how = g, "có thừa số nhỏ hơn 2^16, phần còn lại là số nguyên tố"
        elif n in shared:
            factor, how = shared[n], "chung một số nguyên tố với khóa khác trong bộ tệp"
        elif (p := _fermat(n)) is not None:
            factor, how = p, "hai số nguyên tố quá gần nhau (Fermat)"
        elif (p := _wiener(e, n)) is not None:
            factor, how = p, "số mũ bí mật d quá nhỏ (Wiener)"
        if factor and n % factor == 0:
            found.append(Risk("RSA_MODULUS_FACTORED", path, line, subject,
                              f"{n.bit_length()} bit: {how}; đã kiểm tra p·q = n"))
        if len(exponents[n]) > 1:
            # two key pairs over one n: gcd(e1, e2) = 1 opens a message sent to both, and whoever
            # holds one private key factors n and has the other
            found.append(Risk("RSA_MODULUS_SHARED", path, line, subject,
                              f"{n.bit_length()} bit: cùng n với khóa khác, e = "
                              + ", ".join(map(str, sorted(exponents[n])[:4]))))
        if e == 1 or e % 2 == 0:
            found.append(Risk("RSA_EXPONENT_INVALID", path, line, subject, f"e = {e}"))
        elif e <= SMALL_EXPONENT:  # Håstad and Coppersmith need a small e such as 3, 5 or 17
            found.append(Risk("RSA_EXPONENT_SMALL", path, line, subject, f"e = {e}"))
    return found


# PKCS#1 v1.5 DigestInfo prefixes: the ASN.1 header before the raw hash in a padded RSA signature.
DIGESTINFO = {
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
    "sha224": bytes.fromhex("302d300d06096086480165030402040500041c"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}


def _crt_fault_factor(n: int, e: int, em_int: int, signature: int) -> int | None:
    """Boneh-DeMillo-Lipton / Lenstra: a faulty RSA-CRT signature is correct modulo one prime but
    not the other, so gcd(s^e - EM, n) is that prime. Confirms the key is already compromised; the
    recovered factor is only used to check p divides n and is never stored."""
    if not (1 < signature < n):
        return None
    factor = math.gcd(pow(signature, e, n) - em_int, n)
    return factor if 1 < factor < n and n % factor == 0 else None


def _pkcs1v15_em(cert: x509.Certificate, n: int) -> int | None:
    """The encoded message a verifier reconstructs for this self-signed certificate, or None when
    the padding is not PKCS#1 v1.5 (PSS is randomised and carries no fixed EM to compare)."""
    name = _signature_hash(cert)
    prefix = DIGESTINFO.get(name or "")
    if prefix is None:
        return None
    import hashlib
    try:
        digest = hashlib.new(name, cert.tbs_certificate_bytes).digest()
    except ValueError:
        return None
    info = prefix + digest
    klen = (n.bit_length() + 7) // 8
    if klen < len(info) + 11:
        return None
    em = b"\x00\x01" + b"\xff" * (klen - 3 - len(info)) + b"\x00" + info
    return int.from_bytes(em, "big")


# signature algorithms that cryptography does not name: OIW and old PKCS #1 identifiers


# signature algorithms that cryptography does not name: OIW and old PKCS #1 identifiers
OLD_SIGNATURES = {"1.3.14.3.2.27": "sha1", "1.3.14.3.2.29": "sha1", "1.3.14.3.2.3": "md5",
                  "1.2.840.113549.1.1.2": "md2", "1.2.840.113549.1.1.4": "md5",
                  "1.2.840.10040.4.3": "sha1"}


def _signature_hash(cert: x509.Certificate) -> str | None:
    try:
        algorithm = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        return OLD_SIGNATURES.get(cert.signature_algorithm_oid.dotted_string)
    return algorithm.name if algorithm else None


def _crl_signed_by(crl: x509.CertificateRevocationList, issuer: x509.Certificate) -> bool:
    try:
        return crl.is_signature_valid(issuer.public_key())
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return False


def _readable(cert: x509.Certificate) -> bool:
    try:
        cert.public_key()
    except (ValueError, UnsupportedAlgorithm):
        return False
    return True


def probably_prime(n: int, rounds: int = 32) -> bool:
    """Miller-Rabin with random bases (FIPS 186-5 B.3): a composite passes with chance 4^-rounds."""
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


@dataclass(frozen=True)
class DhNumbers:
    p: int
    g: int
    q: int | None


def _der_integers(data: bytes) -> list[int]:
    """The INTEGERs of one DER SEQUENCE. A library refuses parameters it judges invalid, and those
    are exactly the ones to report, so they are read by hand."""
    def length(at: int) -> tuple[int, int]:
        first = data[at]
        if first < 0x80:
            return first, at + 1
        count = first & 0x7F
        if not 1 <= count <= 4:
            raise ValueError("length")
        return int.from_bytes(data[at + 1 : at + 1 + count], "big"), at + 1 + count

    if data[:1] != b"\x30":
        raise ValueError("not a sequence")
    size, at = length(1)
    end, out = min(at + size, len(data)), []
    while at < end and len(out) < 6:
        if data[at] != 0x02:
            raise ValueError("not an integer")
        size, at = length(at + 1)
        out.append(int.from_bytes(data[at : at + size], "big"))
        at += size
    return out


def _dh_numbers(block: bytes, x942: bool) -> DhNumbers:
    body = b"".join(line for line in block.splitlines() if not line.startswith(b"-----"))
    try:
        values = _der_integers(base64.b64decode(body))
    except (binascii.Error, IndexError) as exc:
        raise ValueError("DH parameters") from exc
    if len(values) < 2 or values[0] < 5:
        raise ValueError("DH parameters")
    # PKCS #3: p, g [, length]; X9.42 (RFC 3279): p, g, q, ...
    return DhNumbers(values[0], values[1], values[2] if x942 and len(values) > 2 else None)


def dh_weaknesses(path: str, line: int, numbers: DhNumbers) -> list[Risk]:
    p, q = numbers.p, numbers.q
    out = []
    if p.bit_length() < 2048:
        out.append(Risk("DH_PARAMETERS_WEAK", path, line, "DH parameters", f"p {p.bit_length()} bit"))
    if not probably_prime(p):
        out.append(Risk("DH_MODULUS_NOT_PRIME", path, line, "DH parameters", "p là hợp số"))
    elif not (q and (p - 1) % q == 0 and probably_prime(q)) and not probably_prime((p - 1) // 2):
        out.append(Risk("DH_PRIME_NOT_SAFE", path, line, "DH parameters",
                        "(p−1)/2 không nguyên tố và không có q của nhóm con"))
    return out
