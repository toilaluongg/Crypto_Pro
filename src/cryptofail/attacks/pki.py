"""Weeks 11-13: the checks a client makes on a certificate, and hybrid post-quantum sessions."""

from __future__ import annotations

from datetime import UTC, datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.x509.oid import ExtendedKeyUsageOID as Purpose

from .common import Proof, attack

CODES = {  # as OpenSSL numbers them
    7: "chữ ký trên chứng chỉ không khớp khóa của nơi cấp",
    10: "chứng chỉ đã hết hạn",
    20: "không tìm thấy nơi cấp trong chuỗi hay kho tin cậy",
    26: "mục đích (EKU) không cho làm máy chủ",
    62: "tên máy chủ không có trong SAN",
    79: "nơi cấp không phải CA (BasicConstraints CA:FALSE)",
}


def load(pem: str) -> x509.Certificate:
    return x509.load_pem_x509_certificate(pem.strip().encode())


def read_time(text: str) -> datetime:
    """ISO 8601 or a Unix time."""
    if text.strip().isdigit():
        return datetime.fromtimestamp(int(text), UTC)
    when = datetime.fromisoformat(text.strip())
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def _extension(cert: x509.Certificate, kind: type):
    try:
        return cert.extensions.get_extension_for_class(kind).value
    except x509.ExtensionNotFound:
        return None


def is_ca(cert: x509.Certificate) -> bool:
    found = _extension(cert, x509.BasicConstraints)
    return bool(found and found.ca)


def names_host(cert: x509.Certificate, host: str) -> bool:
    found = _extension(cert, x509.SubjectAlternativeName)
    host = host.strip().lower().rstrip(".")
    for name in found.get_values_for_type(x509.DNSName) if found else []:
        name = name.lower()
        if name == host or (name.startswith("*.") and host.partition(".")[2] == name[2:]):
            return True
    return False


def _signed(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    try:
        cert.verify_directly_issued_by(issuer)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def failures(leaf: str, chain: list[str], root: list[str], host: str, time: str) -> list[int]:
    """Every code that applies to the path from the leaf to a trusted root."""
    cert, now, roots = load(leaf), read_time(time), [load(r) for r in root]
    pool, found, path = [load(c) for c in chain] + roots, set(), [cert]
    while path[-1] not in roots:
        last = path[-1]
        issuers = [c for c in pool if c.subject == last.issuer and c not in path]
        if not issuers:
            found.add(20)
            break
        issuer = next((c for c in issuers if _signed(last, c)), issuers[0])
        if not _signed(last, issuer):
            found.add(7)
        if not is_ca(issuer):
            found.add(79)
        path.append(issuer)
    if any(now > c.not_valid_after_utc for c in path):
        found.add(10)
    usage = _extension(cert, x509.ExtendedKeyUsage)
    if usage and not {Purpose.SERVER_AUTH, Purpose.ANY_EXTENDED_KEY_USAGE} & set(usage):
        found.add(26)
    if not names_host(cert, host):
        found.add(62)
    return sorted(found)


def _check_cert(proof: Proof, leaf, chain, root, host, time) -> bool:
    return bool(proof.secret["codes"]) and proof.secret["codes"] == failures(
        leaf, chain, root, host, time
    )


@attack(
    "cert_invalid", _check_cert, leaf="text", chain="text*?", root="text*", host="text", time="text"
)
def cert_invalid(leaf, chain, root, host, time) -> Proof | None:
    codes = failures(leaf, chain, root, host, time)
    if not codes:
        return None
    return Proof(
        "kiểm tra chứng chỉ thất bại: " + "; ".join(f"mã {c}, {CODES[c]}" for c in codes),
        {"mã lỗi": ", ".join(map(str, codes))},
        {"codes": codes},
    )


POST_QUANTUM_SIGNATURES = ("mldsa", "slhdsa", "0x0904", "0x0905", "0x0906", "dilithium", "sphincs")
CLASSICAL_GROUPS = {
    "x25519",
    "x448",
    "secp256r1",
    "secp384r1",
    "secp521r1",
    "p256",
    "p384",
    "p521",
    "prime256v1",
    "ffdhe2048",
    "ffdhe3072",
    "ffdhe4096",
    "0x001d",
    "0x001e",
    "0x0017",
    "0x0018",
    "0x0019",
    "0x0100",
    "0x0101",
    "0x0102",
}


def _plain(name: str) -> str:
    return name.lower().replace("-", "").replace("_", "").replace(" ", "")


def _check_pq(proof: Proof, signature: list[str], group: list[str]) -> bool:
    i = proof.secret["i"]
    return _plain(group[i]) in CLASSICAL_GROUPS and any(
        _plain(signature[i]).startswith(name) for name in POST_QUANTUM_SIGNATURES
    )


@attack("pq_cert_classical_kex", _check_pq, signature="text*", group="text*")
def pq_cert_classical_kex(signature: list[str], group: list[str]) -> Proof | None:
    for i in range(min(len(signature), len(group))):
        proof = Proof(
            f"phiên thứ {i + 1} dùng chữ ký {signature[i]} nhưng khóa phiên đến từ "
            f"{group[i]}, mà Shor giải được",
            {"nhóm trao khóa": group[i]},
            {"i": i},
        )
        if _check_pq(proof, signature, group):
            return proof
    return None
