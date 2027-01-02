"""Certificate, CSR, CRL and key files, as a server serves them or a deployment holds them.

A finding says what the supplied object is. Whether a running server uses that object is not known
from the file alone, so a finding is ``static_suspicion``.
"""
from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

from ..archives import UploadRejected, expand
from ..config import Settings
from ..models import EvidenceRecord, Finding, FindingStatus, Location, ScanSummary
from ..rules import RULES
from ..storage import EvidenceStore
from . import pki

TOOL_ID = "certificate-analyzer"
VERSION = "0.1.0"
SCOPE = "objects_in_supplied_files_only"
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_FILES = 5000
PKI_SUFFIXES = (".pem", ".crt", ".cer", ".der", ".csr", ".crl", ".pub", ".key")
PKI_NAMES = ("authorized_keys", "known_hosts")
PEM_OBJECT = re.compile(rb"-----BEGIN (?:CERTIFICATE|CERTIFICATE REQUEST|X509 CRL|PUBLIC KEY|"
                        rb"RSA PUBLIC KEY)-----")
# every other certificate reason is K09.2
REASON_RULE = {reason: "K04.1" for reason in (
    "DH_PARAMETERS_WEAK", "DH_PRIME_NOT_SAFE", "DH_MODULUS_NOT_PRIME", "RSA_MODULUS_NOT_VALID",
    "RSA_MODULUS_FACTORED", "RSA_EXPONENT_INVALID", "RSA_EXPONENT_SMALL", "RSA_MODULUS_SHARED")}
REASON_RULE["PRIVATE_KEY_FILE_UNENCRYPTED"] = "K05.1"


def is_pki(path: str, data: bytes) -> bool:
    base = path.rsplit("/", 1)[-1].lower()
    if base in PKI_NAMES or base.endswith(PKI_SUFFIXES):
        return b"-----BEGIN " in data[:65536] or b"ssh-rsa " in data[:65536] or data[:1] == b"\x30"
    # a file of another name counts only when it is nothing but PEM objects
    return data.lstrip()[:11] == b"-----BEGIN " and bool(PEM_OBJECT.search(data[:65536]))


def recognizes(path: str, data: bytes) -> bool:
    return is_pki(path, data)


@dataclass(frozen=True)
class CertificateScanResult:
    summary: ScanSummary
    findings: list[Finding]
    recognized: dict[str, str]


class CertificateScanService:
    def __init__(self, settings: Settings, store: EvidenceStore | None,
                 now: datetime | None = None) -> None:
        self.settings = settings
        self.store = store
        self.now = now

    def scan_uploads(self, items: list[tuple[str, bytes]]) -> CertificateScanResult:
        started = time.perf_counter()
        scan_id = f"CT-{uuid4().hex[:12]}"
        files = expand(items, max_bytes=self.settings.max_capture_bytes, max_files=MAX_FILES)
        digests = {p: "sha256:" + hashlib.sha256(d).hexdigest() for p, d in files}
        blobs, recognized = [], {}
        for path, data in files:
            if len(data) > MAX_FILE_BYTES:
                recognized[path] = "too large (skipped)"
            elif is_pki(path, data):
                blobs.append((path, data))
                recognized[path] = "certificate or key"
            else:
                recognized[path] = "not recognized"
        if not blobs:
            raise UploadRejected("Không có chứng chỉ, CSR, CRL hay khóa nào")
        now = self.now or datetime.now(UTC)
        risks = [(r.reason, r.path, r.line, r.subject, r.detail) for r in pki.audit(blobs, now)]
        findings = [self._finding(scan_id, *risk) for risk in risks]
        summary = ScanSummary(scan_id=scan_id, status="completed", file_count=len(files),
                              finding_count=len(findings),
                              elapsed_ms=int((time.perf_counter() - started) * 1000),
                              analyzer_version=f"certificates-{VERSION}")
        if self.store is not None:
            self._persist(summary, findings, digests, recognized)
        return CertificateScanResult(summary, findings, recognized)

    @staticmethod
    def _finding(scan_id: str, reason: str, path: str, line: int, subject: str,
                 detail: str) -> Finding:
        rule = RULES[REASON_RULE.get(reason, "K09.2")]
        return Finding(
            scan_id=scan_id, rule_id=rule.rule_id, category=rule.category, cwe_id=rule.cwe_id,
            severity=rule.severity, confidence=rule.confidence,
            status=FindingStatus.STATIC_SUSPICION,
            location=Location(path=path, line=max(line, 1), column=0),
            evidence={"reason_codes": [reason], "evidence_scope": SCOPE, "object": subject,
                      "detail": detail,
                      "next_step": "Đối chiếu với chứng chỉ máy chủ thật sự gửi trước khi kết luận."},
            recommendation=rule.recommendation)

    def _persist(self, summary: ScanSummary, findings: list[Finding], digests: dict[str, str],
                 recognized: dict[str, str]) -> None:
        assert self.store is not None
        self.store.save_scan(summary, findings)
        bundle = "sha256:" + hashlib.sha256(
            "\n".join(f"{k}={v}" for k, v in sorted(digests.items())).encode()).hexdigest()
        self.store.save_scan_metadata(summary.scan_id, {
            "kind": "certificates", "tool_id": TOOL_ID, "target_digests": digests,
            "bundle_digest": bundle, "recognized": recognized})
        for finding in findings:
            self.store.add_evidence(finding.finding_id, EvidenceRecord(
                run_id=summary.scan_id, target_digest=digests.get(finding.location.path, bundle),
                tool_id=TOOL_ID, tool_version=VERSION, rule_id=finding.rule_id,
                observed=finding.evidence))
