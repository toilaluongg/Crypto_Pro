"""Dependency scan: inventory -> OSV records -> local applicability -> KEV -> findings."""

from __future__ import annotations

import hashlib
import io
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import uuid4

from ..config import Settings
from ..ingest import UploadRejected, _safe_path
from ..models import EvidenceRecord, Finding, Location, ScanSummary
from ..rules import RULES
from ..storage import EvidenceStore
from .inventory import Component, InventoryError, parse_inventory
from .vulndb import Assessment, VulnStore, assess, recommended_version

TOOL_ID = "dependency-vulnerability-analyzer"
VERSION = "0.1.0"
SCOPE = "declared_in_supplied_inventory_only"
MAX_FILES = 50
MAX_BYTES = 20 * 1024 * 1024
MAX_COMPONENTS = 20_000



def coverage_summary(total: int, checked: int, unchecked: list[str], unpinned: list[str],
                     no_purl: list[str], parse_errors: list[str]) -> dict:
    """How much of the declared inventory was actually compared against advisories.

    Zero findings only means "no known vulnerable version" for the checked part; the rest is
    reported as not verified so a user cannot read safety from a bare zero.
    """
    declared = total + len(no_purl)
    ratio = round(checked / declared, 4) if declared else 0.0
    if declared and checked == declared and not parse_errors:
        status = "complete"
    elif checked:
        status = "partial"
    else:
        status = "none"
    return {
        "declared": declared,
        "checked": checked,
        "unchecked": len(unchecked),
        "unpinned": len(unpinned),
        "without_purl": len(no_purl),
        "unreadable_files": len(parse_errors),
        "checked_ratio": ratio,
        "status": status,
        "note": ("Đã đối chiếu toàn bộ component khai báo." if status == "complete" else
                 f"Chỉ {checked}/{declared} mục được đối chiếu advisory; kết quả không nói gì "
                 "về phần còn lại, kể cả khi có 0 finding."),
    }

class DependencyRejected(UploadRejected):
    pass


@dataclass
class DependencyScanResult:
    summary: ScanSummary
    findings: list[Finding]
    components: list[Component]
    assessments: list[Assessment]
    info: dict[str, Any] = field(default_factory=dict)


def _expand(items: list[tuple[str, bytes]]) -> list[tuple[str, bytes]]:
    files: list[tuple[str, bytes]] = []
    total = 0
    for name, data in items:
        if name.lower().endswith(".zip"):
            try:
                archive = zipfile.ZipFile(io.BytesIO(data))
            except zipfile.BadZipFile as exc:
                raise DependencyRejected("ZIP không hợp lệ") from exc
            for info in archive.infolist():
                if info.is_dir():
                    continue
                inner = _safe_path(info.filename)
                total += info.file_size
                if total > MAX_BYTES or inner.lower().endswith(".zip"):
                    raise DependencyRejected("ZIP vượt giới hạn hoặc lồng nhau")
                files.append((inner, archive.read(info)))
        else:
            total += len(data)
            files.append((_safe_path(name), data))
        if total > MAX_BYTES or len(files) > MAX_FILES:
            raise DependencyRejected(f"Tối đa {MAX_FILES} file / {MAX_BYTES // 2**20} MiB")
    if not files:
        raise DependencyRejected("Không có file SBOM/lockfile")
    return files


def _seed_dirs() -> tuple[Path, ...]:
    """Pinned snapshot shipped with the project: lets scans run offline and reproducibly."""
    candidates = (Path.cwd() / "corpus" / "deps" / "vulndb",
                  Path(__file__).resolve().parents[3] / "corpus" / "deps" / "vulndb")
    return tuple(dict.fromkeys(p for p in candidates if p.is_dir()))


class DependencyScanService:
    def __init__(self, settings: Settings, store: EvidenceStore | None,
                 vulns: VulnStore | None = None) -> None:
        self.settings = settings
        self.store = store
        self.vulns = vulns or VulnStore(settings.db_path.parent / "vulndb",
                                        offline=settings.offline, seeds=_seed_dirs())

    def scan_uploads(self, items: list[tuple[str, bytes]]) -> DependencyScanResult:
        started = time.perf_counter()
        scan_id = f"SB-{uuid4().hex[:12]}"
        files = _expand(items)
        digests: dict[str, str] = {}
        formats: dict[str, str] = {}
        errors: list[str] = []
        components: list[Component] = []
        no_purl: list[str] = []
        for path, data in files:
            digests[path] = "sha256:" + hashlib.sha256(data).hexdigest()
            try:
                found, fmt = parse_inventory(path, data, no_purl)
            except (InventoryError, ValueError) as exc:
                errors.append(str(exc)[:200])
                formats[path] = "unsupported"
                continue
            formats[path] = fmt
            components.extend(found)
        unique: dict[tuple[str, str, str | None], Component] = {}
        for component in components:
            unique.setdefault((*component.key(), component.version), component)
        components = list(unique.values())[:MAX_COMPONENTS]
        if not components and errors:
            raise DependencyRejected("; ".join(errors[:5]))

        online_error = None
        try:
            ids = self.vulns.query_ids(components)
            kev_doc = self.vulns.kev()
        except OSError as exc:  # network failure: fall back to whatever is cached
            online_error = f"{type(exc).__name__}: {exc}"[:200]
            self.vulns.offline = True
            ids = self.vulns.query_ids(components)
            kev_doc = self.vulns.kev()
        kev = kev_doc.get("catalog", {})
        wanted = sorted({v for c in components for v in ids.get(c.purl, [])})
        records = self._records(wanted)
        if len(records) < len(wanted):  # a dropped advisory must not read as "not affected"
            online_error = online_error or (f"{len(wanted) - len(records)}/{len(wanted)} advisory "
                                            "không tải được")
        assessments: list[Assessment] = []
        for component in components:
            for vuln_id in ids.get(component.purl, []):
                wrapped = records.get(vuln_id)
                if wrapped is None:
                    continue
                item = assess(component, wrapped, kev)
                if item is not None:
                    assessments.append(item)
        findings = self._findings(scan_id, assessments)
        unchecked = [c.purl for c in components if c.version and c.purl not in ids]
        unpinned = [f"{c.ecosystem}:{c.name}" for c in components if not c.version]
        coverage = coverage_summary(len(components), len(components) - len(unchecked)
                                    - len(unpinned), unchecked, unpinned, no_purl, errors)
        info = {
            "formats": formats,
            "parse_errors": errors,
            "component_count": len(components),
            "ecosystems": sorted({c.ecosystem for c in components}),
            "unpinned_components": unpinned[:200],
            "unchecked_components": unchecked[:200],
            "components_without_purl": no_purl[:200],
            "coverage": coverage,
            "assessment_counts": {m: sum(1 for a in assessments if a.match == m)
                                  for m in ("applicable", "not_affected", "candidate")},
            "kev_provenance": kev_doc.get("provenance"),
            "osv_api": "https://api.osv.dev/v1",
            "offline": self.vulns.offline,
            "online_error": online_error,
            "cache": dict(self.vulns.stats),
        }
        summary = ScanSummary(
            scan_id=scan_id,
            status=("completed_with_warnings"
                    if errors or online_error or coverage["status"] != "complete"
                    else "completed"),
            file_count=len(files),
            finding_count=len(findings),
            elapsed_ms=int((time.perf_counter() - started) * 1000),
            analyzer_version=f"deps-{VERSION}",
        )
        if self.store is not None:
            self._persist(summary, findings, digests, info)
        return DependencyScanResult(summary, findings, components, assessments, info)

    def _records(self, vuln_ids: list[str]) -> dict[str, dict]:
        from concurrent.futures import ThreadPoolExecutor

        def load(vuln_id: str) -> tuple[str, dict | None]:
            try:
                return vuln_id, self.vulns.record(vuln_id)
            except (OSError, ValueError):
                return vuln_id, None

        with ThreadPoolExecutor(max_workers=8) as pool:
            return {k: v for k, v in pool.map(load, vuln_ids) if v is not None}

    @staticmethod
    def _dedupe(items: list[Assessment]) -> list[Assessment]:
        """One entry per vulnerability: GHSA/PYSEC/GO records sharing a CVE are merged."""
        ranked = sorted(items, key=lambda i: (not i.vuln_id.startswith("GHSA-"), i.vuln_id))
        kept: list[Assessment] = []
        seen: set[str] = set()
        for item in ranked:
            keys = set(item.cves) or {item.vuln_id}
            if keys & seen:
                continue
            seen |= keys | {item.vuln_id, *item.aliases}
            kept.append(item)
        return kept

    @classmethod
    def _findings(cls, scan_id: str, assessments: list[Assessment]) -> list[Finding]:
        grouped: dict[tuple[str, str, str | None], list[Assessment]] = {}
        for item in assessments:
            if item.match == "applicable":
                grouped.setdefault((*item.component.key(), item.component.version), []).append(item)
        findings: list[Finding] = []
        for _, all_items in sorted(grouped.items()):
            items = cls._dedupe(all_items)
            component = items[0].component
            crypto = any(i.crypto_relevant for i in items)
            rule = RULES["KN019" if crypto else "KN020"]
            kev_hits = [i.kev for i in items if i.kev]
            reasons = {"VERSION_IN_ADVISORY_AFFECTED_RANGE"}
            if kev_hits:
                reasons.add("CISA_KEV_KNOWN_EXPLOITED")
            if crypto:
                reasons.add("CRYPTO_RELEVANT_COMPONENT")
            findings.append(Finding(
                scan_id=scan_id,
                rule_id=rule.rule_id,
                category=rule.category,
                cwe_id=rule.cwe_id,
                severity="critical" if kev_hits else rule.severity,
                confidence=rule.confidence,
                status=rule.default_status,
                location=Location(path=component.source, line=component.line, column=0),
                evidence={
                    "reason_codes": sorted(reasons),
                    "evidence_scope": SCOPE,
                    "component": {"ecosystem": component.ecosystem, "name": component.name,
                                  "version": component.version, "purl": component.purl},
                    "recommended_version": recommended_version(component, items),
                    "kev": kev_hits,
                    "vulnerabilities": [
                        {"id": i.vuln_id, "cves": i.cves, "aliases": i.aliases[:10],
                         "summary": i.summary, "cwes": i.cwes, "severity": i.severity,
                         "cvss": i.cvss_vectors[:2], "fixed_versions": i.fixed_versions[:10],
                         "kev": i.kev, "published": i.published, "source_url": i.source_url,
                         "source_sha256": i.source_sha256, "match": i.match}
                        for i in sorted(items, key=lambda x: (x.kev is None, x.vuln_id))[:50]
                    ],
                    "occurrence_count": len(items),
                    "files": [component.source],
                },
                recommendation=rule.recommendation,
            ))
        return findings

    def _persist(self, summary: ScanSummary, findings: list[Finding], digests: dict[str, str],
                 info: dict[str, Any]) -> None:
        assert self.store is not None
        self.store.save_scan(summary, findings)
        bundle = "sha256:" + hashlib.sha256(
            "\n".join(f"{k}={v}" for k, v in sorted(digests.items())).encode()).hexdigest()
        self.store.save_scan_metadata(summary.scan_id, {
            "kind": "sbom", "tool_id": TOOL_ID, "target_digests": digests,
            "bundle_digest": bundle, "dependencies": info,
        })
        for finding in findings:
            self.store.add_evidence(finding.finding_id, EvidenceRecord(
                run_id=summary.scan_id, target_digest=bundle, tool_id=TOOL_ID,
                tool_version=VERSION, rule_id=finding.rule_id, observed=finding.evidence))


__all__ = ["DependencyRejected", "DependencyScanResult", "DependencyScanService"]
