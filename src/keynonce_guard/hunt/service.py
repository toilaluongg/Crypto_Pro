"""Hunt scan: real audit logs -> normalised events -> baseline analytics -> findings."""

from __future__ import annotations

import hashlib
import io
import time
import zipfile
from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

from ..capture.runs import (
    RUNS_MANIFEST,
    RunManifestError,
    assign_runs,
    parse_runs_manifest,
    summarize_runs,
)
from ..evidence import Fingerprinter
from ..ingest import UploadRejected, _safe_path
from ..models import EvidenceRecord, Finding, Location, ScanSummary
from ..rules import RULES
from ..storage import EvidenceStore
from .adapters import AdapterError, AuditEvent, parse_log
from .analytics import Baseline, BaselineError, Hit, learn_baseline, parse_baseline, run_analytics

TOOL_ID = "audit-log-hunting-analytics"
VERSION = "0.1.0"
SCOPE = "observed_in_supplied_audit_logs_hypothesis_only"
MAX_FILES = 50
MAX_BYTES = 50 * 1024 * 1024
MAX_EVENTS = 500_000


class HuntRejected(UploadRejected):
    pass


@dataclass
class HuntScanResult:
    summary: ScanSummary
    findings: list[Finding]
    events: list[AuditEvent]
    info: dict[str, Any] = field(default_factory=dict)


def _expand(items: list[tuple[str, bytes]]) -> list[tuple[str, bytes]]:
    files: list[tuple[str, bytes]] = []
    total = 0
    for name, data in items:
        if name.lower().endswith(".zip"):
            try:
                archive = zipfile.ZipFile(io.BytesIO(data))
            except zipfile.BadZipFile as exc:
                raise HuntRejected("ZIP không hợp lệ") from exc
            for info in archive.infolist():
                if info.is_dir():
                    continue
                inner = _safe_path(info.filename)
                if inner.lower().endswith(".zip"):
                    raise HuntRejected("Không chấp nhận ZIP lồng nhau")
                total += info.file_size
                if total > MAX_BYTES:
                    raise HuntRejected("Log giải nén vượt 50 MiB")
                files.append((inner, archive.read(info)))
        else:
            total += len(data)
            files.append((_safe_path(name), data))
        if len(files) > MAX_FILES or total > MAX_BYTES:
            raise HuntRejected(f"Tối đa {MAX_FILES} file / 50 MiB")
    return files


class HuntScanService:
    def __init__(self, store: EvidenceStore | None) -> None:
        self.store = store

    def scan_uploads(self, items: list[tuple[str, bytes]],
                     baseline_data: bytes | None = None) -> HuntScanResult:
        started = time.perf_counter()
        scan_id = f"HT-{uuid4().hex[:12]}"
        try:
            supplied = parse_baseline(baseline_data) if baseline_data else None
        except BaselineError as exc:
            raise HuntRejected(str(exc)) from exc
        files, manifest, duplicates = self._split(_expand(items))
        events: list[AuditEvent] = []
        file_events: dict[str, int] = {}
        file_times: dict[str, list[float]] = {}
        digests: dict[str, str] = {}
        formats: dict[str, dict[str, int]] = {}
        errors: list[str] = []
        for path, data in files:
            digests[path] = "sha256:" + hashlib.sha256(data).hexdigest()
            try:
                parsed, seen = parse_log(path, data)
            except (AdapterError, ValueError) as exc:
                errors.append(f"{path}: {exc}"[:200])
                formats[path] = {"unsupported": 1}
                continue
            formats[path] = seen
            file_events[path] = len(parsed)
            stamps = [e.timestamp.timestamp() for e in parsed]
            if stamps:
                file_times[path] = [min(stamps), max(stamps)]
            events.extend(parsed)
            if len(events) > MAX_EVENTS:
                raise HuntRejected(f"Vượt ngân sách {MAX_EVENTS} sự kiện")
        recognized = sum(v for seen in formats.values() for k, v in seen.items()
                         if k not in ("unrecognized", "unsupported", "malformed"))
        if not recognized:
            raise HuntRejected("Không nhận diện được log nào (CloudTrail, Azure Key Vault, GCP "
                               "Audit, auditd, Sysmon)" + (f": {errors[0]}" if errors else ""))
        events.sort(key=lambda e: (e.timestamp, e.path, e.line))
        baseline = supplied or learn_baseline(events)
        hits = run_analytics(events, baseline)
        fingerprinter = Fingerprinter()  # per-scan key: resources correlate within a scan only
        findings = [self._finding(scan_id, hit, baseline, fingerprinter) for hit in hits]
        run_of, methods = assign_runs([path for path, _ in files], manifest)
        runs = summarize_runs(run_of, methods, file_events, findings, duplicates, unit="events",
                              file_times=file_times)
        runs["note"] = ("Baseline và analytic chạy trên toàn bộ log; lần chạy chỉ dùng để quy kết "
                        "nguồn và đếm lặp lại. Cùng mã lần chạy với bộ PCAP thì đối chiếu được "
                        "hai báo cáo theo mã đó.")
        operations: dict[str, int] = {}
        for event in events:
            operations[event.operation] = operations.get(event.operation, 0) + 1
        info = {
            "formats": formats,
            "parse_errors": errors,
            "event_count": len(events),
            "operations": operations,
            "sources": sorted({e.source for e in events}),
            "time_range": ([events[0].timestamp.isoformat(), events[-1].timestamp.isoformat()]
                           if events else None),
            "baseline": baseline.public(),
            "runs": runs,
        }
        summary = ScanSummary(
            scan_id=scan_id,
            status="completed_with_warnings" if errors or duplicates else "completed",
            file_count=len(files),
            finding_count=len(findings),
            elapsed_ms=int((time.perf_counter() - started) * 1000),
            analyzer_version=f"hunt-{VERSION}",
        )
        if self.store is not None:
            self._persist(summary, findings, digests, info)
        return HuntScanResult(summary, findings, events, info)

    @staticmethod
    def _split(files: list[tuple[str, bytes]]
               ) -> tuple[list[tuple[str, bytes]], dict[str, str] | None, dict[str, str]]:
        """Pull out runs.json and drop byte-identical logs (they would double-count events)."""
        kept: list[tuple[str, bytes]] = []
        manifest: dict[str, str] | None = None
        duplicates: dict[str, str] = {}
        seen: dict[str, str] = {}
        for path, data in files:
            if path.rsplit("/", 1)[-1].lower() == RUNS_MANIFEST:
                try:
                    manifest = parse_runs_manifest(data)
                except RunManifestError as exc:
                    raise HuntRejected(str(exc)) from exc
                continue
            digest = hashlib.sha256(data).hexdigest()
            if digest in seen:
                duplicates[path] = seen[digest]
                continue
            seen[digest] = path
            kept.append((path, data))
        return kept, manifest, duplicates

    @staticmethod
    def _finding(scan_id: str, hit: Hit, baseline: Baseline, fp: Fingerprinter) -> Finding:
        rule = RULES[hit.rule_id]
        first = hit.events[0]
        resources = sorted({fp.fingerprint("key_id", e.resource.encode()) for e in hit.events
                            if e.resource})
        return Finding(
            scan_id=scan_id,
            rule_id=rule.rule_id,
            category=rule.category,
            cwe_id=rule.cwe_id,
            severity=rule.severity,
            confidence=rule.confidence,
            status=rule.default_status,
            location=Location(path=first.path, line=first.line, column=0),
            evidence={
                "reason_codes": sorted(hit.reasons),
                "evidence_scope": SCOPE,
                "subject": hit.group,
                "principal_type": first.principal_type,
                "sources": sorted({e.source for e in hit.events}),
                "operations": sorted({e.raw_operation for e in hit.events}),
                "results": sorted({e.result for e in hit.events}),
                "regions": sorted({e.region for e in hit.events if e.region}),
                "processes": sorted({e.process for e in hit.events if e.process}),
                "resource_types": sorted({e.resource_type for e in hit.events}),
                "resource_fingerprints": resources[:20],
                "distinct_resources": len(resources),
                "first_seen": first.timestamp.isoformat(),
                "last_seen": hit.events[-1].timestamp.isoformat(),
                "event_ids": [e.event_id for e in hit.events[:50]],
                "event_locations": [f"{e.path}:{e.line}" for e in hit.events[:20]],
                "baseline_source": baseline.source,
                **hit.detail,
                "occurrence_count": len(hit.events),
                "files": sorted({e.path for e in hit.events}),
                "note": "Giả thuyết hunting dựa trên sự kiện khớp analytic; không phải bằng "
                        "chứng compromise. Cần người điều tra xác nhận.",
            },
            recommendation=rule.recommendation,
        )

    def _persist(self, summary: ScanSummary, findings: list[Finding], digests: dict[str, str],
                 info: dict[str, Any]) -> None:
        assert self.store is not None
        self.store.save_scan(summary, findings)
        bundle = "sha256:" + hashlib.sha256(
            "\n".join(f"{k}={v}" for k, v in sorted(digests.items())).encode()).hexdigest()
        self.store.save_scan_metadata(summary.scan_id, {
            "kind": "hunt", "tool_id": TOOL_ID, "target_digests": digests,
            "bundle_digest": bundle, "hunt": info,
        })
        for finding in findings:
            self.store.add_evidence(finding.finding_id, EvidenceRecord(
                run_id=summary.scan_id, target_digest=bundle, tool_id=TOOL_ID,
                tool_version=VERSION, rule_id=finding.rule_id, observed=finding.evidence))


__all__ = ["HuntRejected", "HuntScanResult", "HuntScanService"]
