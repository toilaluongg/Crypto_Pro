"""Blind round on real, independent artefacts (corpus/real-blind). The certificates are pyca's
public X.509 test vectors, used as-is; labels were read off after the run, not used to tune. The
point is false-alarm behaviour on real data: the new PKI rules stay quiet unless a weakness is
genuinely present, and the tool still catches the real ones. See docs/evidence/real-blind-round.json
and corpus/real-blind/SOURCES.md."""

from __future__ import annotations

from pathlib import Path

from keynonce_guard.certificates.service import CertificateScanService
from keynonce_guard.config import Settings
from keynonce_guard.storage import EvidenceStore

ROOT = Path(__file__).resolve().parent.parent
CERTS = ROOT / "corpus/real-blind/certs"


def _scan(tmp_path):
    items = [(p.name, p.read_bytes()) for p in sorted(CERTS.iterdir()) if p.is_file()]
    settings = Settings(tmp_path / "db.sqlite", False, "", "", "", 1)
    store = EvidenceStore(tmp_path / "db.sqlite")
    return CertificateScanService(settings, store).scan_uploads(items)


def test_real_certificates_flag_only_genuine_weaknesses(tmp_path) -> None:
    result = _scan(tmp_path)
    reasons = sorted(f.evidence["reason_codes"][0] for f in result.findings)
    # expired (cryptography.io 2018, Let's Encrypt X3 2021, RapidSSL G3 2022), one over-long leaf
    # lifetime, one real 1024-bit RSA root — every one a true weakness of a real certificate.
    assert reasons == ["CERT_EXPIRED", "CERT_EXPIRED", "CERT_EXPIRED",
                       "CERT_LEAF_LIFETIME_LONG", "CERT_RSA_KEY_SHORT"]


def test_no_fabricated_crt_fault_or_off_curve_on_real_certs(tmp_path) -> None:
    result = _scan(tmp_path)
    reasons = {f.evidence["reason_codes"][0] for f in result.findings}
    # the new checks must not cry wolf on healthy real certificates
    assert "RSA_SIGNATURE_DOES_NOT_VERIFY" not in reasons
    assert "RSA_MODULUS_FACTORED" not in reasons
    assert "EC_POINT_NOT_ON_CURVE_ACCEPTED" not in reasons
