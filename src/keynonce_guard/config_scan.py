"""Deterministic scan of TLS/SSH server configuration files (parsed as text, never executed).

Supported directives:

* OpenSSH ``sshd_config`` / ``ssh_config``: Ciphers, MACs, KexAlgorithms, HostKeyAlgorithms,
  PubkeyAcceptedAlgorithms/KeyTypes, Protocol;
* nginx: ``ssl_protocols``, ``ssl_ciphers``;
* Apache httpd: ``SSLProtocol``, ``SSLCipherSuite``;
* OpenSSL ``openssl.cnf``: ``MinProtocol``, ``CipherString``.

A configuration finding says what the file *allows*; it is ``static_suspicion`` until a probe or a
capture observes the endpoint actually negotiating it.
"""

from __future__ import annotations

import hashlib
import io
import re
import time
import zipfile
from dataclasses import dataclass
from uuid import uuid4

from .capture.ssh import weak_reasons
from .config import Settings
from .ingest import UploadRejected, _safe_path
from .models import EvidenceRecord, Finding, FindingStatus, Location, ScanSummary
from .rules import RULES
from .storage import EvidenceStore

TOOL_ID = "config-file-analyzer"
VERSION = "0.1.0"
SCOPE = "declared_in_supplied_configuration_only"
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 200
LEGACY_PROTOCOLS = {"sslv2": "SSLV2", "sslv3": "SSLV3", "tlsv1": "TLS1_0", "tlsv1.0": "TLS1_0",
                    "tlsv1.1": "TLS1_1"}
APACHE_ALL = {"tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"}
WEAK_CIPHER_TOKENS = (
    ("RC4", "RC4"), ("3DES", "3DES"), ("DES-CBC3", "3DES"), ("DES-CBC", "DES"),
    ("EXPORT", "EXPORT"), ("EXP-", "EXPORT"), ("ENULL", "NULL"), ("ANULL", "ANON"),
    ("NULL", "NULL"), ("ADH", "ANON"), ("AECDH", "ANON"), ("MD5", "MD5"), ("RC2", "RC2"),
    ("IDEA", "IDEA"), ("SEED", "SEED"),
)
SSH_KIND = {
    "ciphers": "enc", "macs": "mac", "kexalgorithms": "kex", "hostkeyalgorithms": "hostkey",
    "pubkeyacceptedalgorithms": "hostkey", "pubkeyacceptedkeytypes": "hostkey",
    "casignaturealgorithms": "hostkey",
}
SSH_HINTS = re.compile(r"^\s*(PermitRootLogin|PasswordAuthentication|HostKey|AuthorizedKeysFile|"
                       r"ChallengeResponseAuthentication|UsePAM|Subsystem)\b", re.IGNORECASE | re.MULTILINE)


class ConfigRejected(UploadRejected):
    pass


@dataclass(frozen=True)
class ConfigScanResult:
    summary: ScanSummary
    findings: list[Finding]
    files: dict[str, str]
    recognized: dict[str, list[str]]


@dataclass
class _Hit:
    rule_id: str
    path: str
    line: int
    reason: str
    directive: str
    value: str


def _weak_cipher_string(value: str) -> list[str]:
    reasons: list[str] = []
    for token in re.split(r"[:\s,]+", value):
        if not token or token[0] in "!-" or token.startswith("@"):
            continue
        if token.upper().startswith("@SECLEVEL=0") or token.upper() == "@SECLEVEL=0":
            continue
        upper = token.lstrip("+").upper()
        for marker, reason in WEAK_CIPHER_TOKENS:
            if marker in upper:
                reasons.append(f"CONFIG_ALLOWS_{reason}_CIPHER")
                break
    if re.search(r"@SECLEVEL=0", value, re.IGNORECASE):
        reasons.append("CONFIG_OPENSSL_SECLEVEL_0")
    return sorted(set(reasons))


def _apache_protocols(tokens: list[str]) -> set[str]:
    enabled: set[str] = set()
    for token in tokens:
        low = token.lower()
        if low in ("all", "+all"):
            enabled |= APACHE_ALL
        elif low.startswith("-"):
            name = low[1:]
            enabled -= APACHE_ALL if name == "all" else {name}
        else:
            name = low.lstrip("+")
            enabled |= APACHE_ALL if name == "all" else {name}
    return enabled


def _strip_comment(line: str) -> str:
    return line.split("#", 1)[0].strip()


def scan_text(path: str, text: str) -> tuple[list[_Hit], list[str]]:
    hits: list[_Hit] = []
    kinds: set[str] = set()
    lower_name = path.lower().rsplit("/", 1)[-1]
    is_ssh = "ssh" in lower_name or bool(SSH_HINTS.search(text))
    for number, raw in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw).rstrip(";").strip()
        if not line:
            continue
        parts = line.split(None, 1)
        directive = parts[0]
        value = parts[1].strip().strip('"\'') if len(parts) > 1 else ""
        key = directive.lower().rstrip("=").strip()
        if "=" in directive and len(parts) == 1:  # openssl.cnf "Key=Value"
            key, _, value = directive.partition("=")
            key = key.lower().strip()
        elif value.startswith("="):
            value = value[1:].strip()

        def hit(rule: str, reason: str, _n: int = number, _d: str = directive,
                _v: str = value) -> None:
            hits.append(_Hit(rule, path, _n, reason, _d.rstrip("="), _v[:200]))

        if key == "ssl_protocols":
            kinds.add("nginx")
            for token in value.split():
                code = LEGACY_PROTOCOLS.get(token.lower())
                if code:
                    hit("KN010", f"CONFIG_ALLOWS_{code}")
        elif key == "sslprotocol":
            kinds.add("apache")
            for token in sorted(_apache_protocols(value.split())):
                code = LEGACY_PROTOCOLS.get(token)
                if code:
                    hit("KN010", f"CONFIG_ALLOWS_{code}")
        elif key in ("ssl_ciphers", "sslciphersuite"):
            kinds.add("nginx" if key == "ssl_ciphers" else "apache")
            for reason in _weak_cipher_string(value):
                hit("KN010", reason)
        elif key == "minprotocol":
            kinds.add("openssl")
            code = LEGACY_PROTOCOLS.get(value.lower())
            if code:
                hit("KN010", f"CONFIG_ALLOWS_{code}")
        elif key == "cipherstring":
            kinds.add("openssl")
            for reason in _weak_cipher_string(value):
                hit("KN010", reason)
        elif is_ssh and key in SSH_KIND:
            kinds.add("openssh")
            kind = SSH_KIND[key]
            for algorithm in value.split(","):
                name = algorithm.strip().lstrip("+^")
                if not name or algorithm.strip().startswith("-"):
                    continue
                reason = weak_reasons(name, kind)
                if reason:
                    hit("KN016", f"CONFIG_ALLOWS_{reason}")
        elif is_ssh and key == "protocol":
            kinds.add("openssh")
            if "1" in value.replace(" ", "").split(","):
                hit("KN016", "CONFIG_ALLOWS_SSH_PROTOCOL_1")
    return hits, sorted(kinds)


def _expand(items: list[tuple[str, bytes]]) -> list[tuple[str, bytes]]:
    files: list[tuple[str, bytes]] = []
    for name, data in items:
        if name.lower().endswith(".zip"):
            try:
                archive = zipfile.ZipFile(io.BytesIO(data))
            except zipfile.BadZipFile as exc:
                raise ConfigRejected("ZIP không hợp lệ") from exc
            total = 0
            for info in archive.infolist():
                if info.is_dir():
                    continue
                inner = _safe_path(info.filename)
                if inner.lower().endswith(".zip"):
                    raise ConfigRejected("Không chấp nhận ZIP lồng nhau")
                if info.file_size > MAX_FILE_BYTES:
                    raise ConfigRejected(f"{inner}: vượt {MAX_FILE_BYTES} byte")
                total += info.file_size
                if total > 20 * 1024 * 1024:
                    raise ConfigRejected("ZIP giải nén vượt 20 MiB")
                files.append((inner, archive.read(info)))
        else:
            if len(data) > MAX_FILE_BYTES:
                raise ConfigRejected(f"{name}: vượt {MAX_FILE_BYTES} byte")
            files.append((_safe_path(name), data))
        if len(files) > MAX_FILES:
            raise ConfigRejected(f"Tối đa {MAX_FILES} file cấu hình")
    if not files:
        raise ConfigRejected("Không có file cấu hình")
    return files


class ConfigScanService:
    def __init__(self, settings: Settings, store: EvidenceStore | None) -> None:
        self.settings = settings
        self.store = store

    def scan_uploads(self, items: list[tuple[str, bytes]]) -> ConfigScanResult:
        started = time.perf_counter()
        scan_id = f"CF-{uuid4().hex[:12]}"
        files = _expand(items)
        digests: dict[str, str] = {}
        recognized: dict[str, list[str]] = {}
        hits: list[_Hit] = []
        for path, data in files:
            digests[path] = "sha256:" + hashlib.sha256(data).hexdigest()
            if b"\x00" in data:
                recognized[path] = ["binary (skipped)"]
                continue
            file_hits, kinds = scan_text(path, data.decode("utf-8", "replace"))
            recognized[path] = kinds or ["not recognized"]
            hits.extend(file_hits)
        findings = self._findings(scan_id, hits)
        summary = ScanSummary(
            scan_id=scan_id,
            status="completed",
            file_count=len(files),
            finding_count=len(findings),
            elapsed_ms=int((time.perf_counter() - started) * 1000),
            analyzer_version=f"config-{VERSION}",
        )
        if self.store is not None:
            self._persist(summary, findings, digests, recognized)
        return ConfigScanResult(summary, findings, digests, recognized)

    @staticmethod
    def _findings(scan_id: str, hits: list[_Hit]) -> list[Finding]:
        grouped: dict[tuple[str, str], list[_Hit]] = {}
        for item in hits:
            grouped.setdefault((item.rule_id, item.path), []).append(item)
        findings: list[Finding] = []
        for (rule_id, path), items in sorted(grouped.items()):
            rule = RULES[rule_id]
            first = min(items, key=lambda h: h.line)
            findings.append(Finding(
                scan_id=scan_id,
                rule_id=rule_id,
                category=rule.category,
                cwe_id=rule.cwe_id,
                severity=rule.severity,
                confidence=rule.confidence,
                status=FindingStatus.STATIC_SUSPICION,
                location=Location(path=path, line=first.line, column=0),
                evidence={
                    "reason_codes": sorted({h.reason for h in items}),
                    "evidence_scope": SCOPE,
                    "occurrence_count": len(items),
                    "files": [path],
                    "occurrences": [{"file": h.path, "line": h.line, "directive": h.directive,
                                     "value": h.value, "reason": h.reason}
                                    for h in sorted(items, key=lambda h: h.line)[:12]],
                    "next_step": "Xác nhận bằng probe endpoint hoặc capture trước khi kết luận.",
                },
                recommendation=rule.recommendation,
            ))
        return findings

    def _persist(self, summary: ScanSummary, findings: list[Finding], digests: dict[str, str],
                 recognized: dict[str, list[str]]) -> None:
        assert self.store is not None
        self.store.save_scan(summary, findings)
        bundle = "sha256:" + hashlib.sha256(
            "\n".join(f"{k}={v}" for k, v in sorted(digests.items())).encode()).hexdigest()
        self.store.save_scan_metadata(summary.scan_id, {
            "kind": "config", "tool_id": TOOL_ID, "target_digests": digests,
            "bundle_digest": bundle, "recognized": recognized,
        })
        for finding in findings:
            self.store.add_evidence(finding.finding_id, EvidenceRecord(
                run_id=summary.scan_id, target_digest=bundle, tool_id=TOOL_ID,
                tool_version=VERSION, rule_id=finding.rule_id, observed=finding.evidence,
            ))
