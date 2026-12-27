"""Scan of Terraform, Kubernetes/Istio manifests and certificate, CSR, CRL and key files.

What a finding says: the file declares this setting, or this object is in the upload. Whether it is
the deployed state is not known, so a finding is ``static_suspicion`` and its class is at most
``likely`` (exploitability.py).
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
from ..source_facts import code_role
from ..storage import EvidenceStore
from . import iac, pki

TOOL_ID = "posture-analyzer"
VERSION = "0.1.0"
SCOPE = "declared_in_supplied_files_only"
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_FILES = 5000
IAC_SUFFIXES = (".tf",)
PKI_SUFFIXES = (".pem", ".crt", ".cer", ".der", ".csr", ".crl", ".pub", ".key")
PKI_NAMES = ("authorized_keys", "known_hosts")
MANIFEST = re.compile(rb"(?m)^apiVersion:\s*\S+\s*$[\s\S]{0,4000}?^kind:\s*\w+|"
                      rb"^kind:\s*\w+\s*$[\s\S]{0,4000}?^apiVersion:\s*\S+")
PEM_OBJECT = re.compile(rb"-----BEGIN (?:CERTIFICATE|CERTIFICATE REQUEST|X509 CRL|PUBLIC KEY|"
                        rb"RSA PUBLIC KEY)-----")
REASON_RULE = {
    "ADMIN_PORT_OPEN_TO_INTERNET": "KN045", "PORT_ANTI_SPOOFING_DISABLED": "KN045",
    "SNAPSHOT_SHARED_WITH_EVERYONE": "KN046", "BUCKET_PUBLIC": "KN046",
    "STORAGE_NOT_ENCRYPTED": "KN046",
    "POLICY_GRANTS_EVERYTHING": "KN047", "PASSROLE_PRIVILEGE_ESCALATION": "KN047",
    "KMS_DECRYPT_ON_EVERY_KEY": "KN047", "EVERY_SECRET_READABLE": "KN047",
    "ROLE_ASSUMABLE_BY_ANYONE": "KN047", "PUBLIC_SERVER_ROLE_KEYS_VIA_METADATA_V1": "KN047",
    "ROLE_KEYS_VIA_METADATA_V1": "KN047", "CLUSTER_ROLE_GRANTS_EVERYTHING": "KN047",
    "CLUSTER_ROLE_READS_EVERY_SECRET": "KN047",
    "SECRET_IN_USER_DATA": "KN048", "SECRET_IN_CONFIGMAP": "KN048",
    "SECRET_IN_CONTAINER_ENV": "KN048", "PRIVATE_KEY_FILE_UNENCRYPTED": "KN048",
    "MESH_ACCEPTS_PLAINTEXT": "KN049", "MESH_CLIENT_SKIPS_PEER_CHECK": "KN049",
    "MESH_POLICY_ALLOWS_ANY_CALLER": "KN049", "POLICY_GRANTS_EVERYTHING_WITH_LIMITS": "KN047",
    "BUCKET_PUBLIC_WEBSITE": "KN046", "BASTION_SSH_OPEN_TO_INTERNET": "KN045", "RSA_MODULUS_NOT_VALID": "KN051", "MESH_MTLS_WITHOUT_AUTHORIZATION": "KN049",
    "METADATA_HOP_LIMIT_REACHES_CONTAINERS": "KN047", "MESH_POLICY_BY_IP_ONLY": "KN049",
    "LONG_LIVED_ACCESS_KEY": "KN047", "SERVICE_ACCOUNT_TOKEN_NEVER_EXPIRES": "KN047",
    "CONFUSED_DEPUTY_NO_SOURCE_CONDITION": "KN047", "SECRET_IN_IMAGE": "KN048",
    "IMAGE_NOT_PINNED_BY_DIGEST": "KN053", "DH_PARAMETERS_WEAK": "KN051",
    "DH_PRIME_NOT_SAFE": "KN051", "DH_MODULUS_NOT_PRIME": "KN051",
    "RSA_MODULUS_FACTORED": "KN051", "RSA_EXPONENT_INVALID": "KN051",
    "RSA_EXPONENT_SMALL": "KN051", "RSA_MODULUS_SHARED": "KN051",
}  # every other certificate reason is KN050


# a file named as a sample, or as the failing case of a policy checker's own fixtures
SAMPLE_NAME = re.compile(r"(?i)(?:^|[._-])(?:test|tests|sample|example|dummy|fake|mock|demo)(?:[._-]|$)|"
                         r"[._-](?:fail|failing|deny|bad|noncompliant|insecure|vulnerable)\.[a-z]+$")


def posture_role(path: str) -> str:
    role = code_role(path)
    base = path.replace("\\", "/").rsplit("/", 1)[-1]
    return "example" if role == "product" and SAMPLE_NAME.search(base) else role


def is_iac(path: str, data: bytes) -> bool:
    return path.lower().endswith(IAC_SUFFIXES) or iac.is_dockerfile(path)


def is_manifest(path: str, data: bytes) -> bool:
    return path.lower().endswith((".yaml", ".yml")) and bool(MANIFEST.search(data[:200_000]))


def is_pki(path: str, data: bytes) -> bool:
    base = path.rsplit("/", 1)[-1].lower()
    if base in PKI_NAMES or base.endswith(PKI_SUFFIXES):
        return b"-----BEGIN " in data[:65536] or b"ssh-rsa " in data[:65536] or data[:1] == b"\x30"
    # a file of another name counts only when it is nothing but PEM objects
    return data.lstrip()[:11] == b"-----BEGIN " and bool(PEM_OBJECT.search(data[:65536]))


def recognizes(path: str, data: bytes) -> bool:
    return is_iac(path, data) or is_manifest(path, data) or is_pki(path, data)


@dataclass(frozen=True)
class PostureScanResult:
    summary: ScanSummary
    findings: list[Finding]
    recognized: dict[str, str]


class PostureScanService:
    def __init__(self, settings: Settings, store: EvidenceStore | None,
                 now: datetime | None = None) -> None:
        self.settings = settings
        self.store = store
        self.now = now

    def scan_uploads(self, items: list[tuple[str, bytes]]) -> PostureScanResult:
        started = time.perf_counter()
        scan_id = f"IF-{uuid4().hex[:12]}"
        files = expand(items, max_bytes=self.settings.max_capture_bytes, max_files=MAX_FILES)
        digests = {p: "sha256:" + hashlib.sha256(d).hexdigest() for p, d in files}
        texts, blobs, recognized = [], [], {}
        for path, data in files:
            if len(data) > MAX_FILE_BYTES:
                recognized[path] = "too large (skipped)"
            elif is_pki(path, data):
                blobs.append((path, data))
                recognized[path] = "certificate or key"
            elif is_iac(path, data) or is_manifest(path, data):
                texts.append((path, data.decode("utf-8", "replace")))
                recognized[path] = ("dockerfile" if iac.is_dockerfile(path) else "terraform"
                                    if is_iac(path, data) else "kubernetes")
            else:
                recognized[path] = "not recognized"
        if not texts and not blobs:
            raise UploadRejected("Không có tệp Terraform, manifest Kubernetes, chứng chỉ hay khóa nào")
        now = self.now or datetime.now(UTC)
        risks = [(r.reason, r.path, r.line, r.resource, r.detail) for r in iac.audit(texts)]
        risks += [(r.reason, r.path, r.line, r.subject, r.detail) for r in pki.audit(blobs, now)]
        findings = [self._finding(scan_id, *risk) for risk in risks]
        summary = ScanSummary(scan_id=scan_id, status="completed", file_count=len(files),
                              finding_count=len(findings),
                              elapsed_ms=int((time.perf_counter() - started) * 1000),
                              analyzer_version=f"posture-{VERSION}")
        if self.store is not None:
            self._persist(summary, findings, digests, recognized)
        return PostureScanResult(summary, findings, recognized)

    @staticmethod
    def _finding(scan_id: str, reason: str, path: str, line: int, subject: str,
                 detail: str) -> Finding:
        rule = RULES[REASON_RULE.get(reason, "KN050")]
        return Finding(
            scan_id=scan_id, rule_id=rule.rule_id, category=rule.category, cwe_id=rule.cwe_id,
            severity=rule.severity, confidence=rule.confidence,
            status=FindingStatus.STATIC_SUSPICION,
            location=Location(path=path, line=max(line, 1), column=0),
            evidence={"reason_codes": [reason], "evidence_scope": SCOPE, "object": subject,
                      "detail": detail, "facts": {"code": posture_role(path), "does": []},
                      "next_step": "Đối chiếu với trạng thái đang chạy (terraform plan, kubectl get, "
                                   "chứng chỉ máy chủ gửi) trước khi kết luận."},
            recommendation=rule.recommendation)

    def _persist(self, summary: ScanSummary, findings: list[Finding], digests: dict[str, str],
                 recognized: dict[str, str]) -> None:
        assert self.store is not None
        self.store.save_scan(summary, findings)
        bundle = "sha256:" + hashlib.sha256(
            "\n".join(f"{k}={v}" for k, v in sorted(digests.items())).encode()).hexdigest()
        self.store.save_scan_metadata(summary.scan_id, {
            "kind": "posture", "tool_id": TOOL_ID, "target_digests": digests,
            "bundle_digest": bundle, "recognized": recognized})
        for finding in findings:
            self.store.add_evidence(finding.finding_id, EvidenceRecord(
                run_id=summary.scan_id, target_digest=digests.get(finding.location.path, bundle),
                tool_id=TOOL_ID, tool_version=VERSION, rule_id=finding.rule_id,
                observed=finding.evidence))
