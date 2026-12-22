from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from uuid import uuid4

from pydantic import ValidationError

from .models import (
    EvidenceRecord,
    Finding,
    FindingStatus,
    Location,
    RngEvent,
    ScanSummary,
    TelemetryEvent,
)
from .rng.detectors import detect
from .rules import RULES
from .storage import EvidenceStore

RAW_FIELDS = {"key", "nonce", "iv", "secret", "private_key", "value", "value_hex", "raw", "token",
              "seed"}


class TelemetryRejected(ValueError):
    pass


def events_with_nonce(states: list[dict]) -> list[dict]:
    return [s for s in states if s["material_type"] in ("nonce", "iv")]


@dataclass(frozen=True)
class TelemetryScanResult:
    summary: ScanSummary
    findings: list[Finding]
    event_count: int


class TelemetryScanService:
    version = "0.2.0"

    def __init__(self, store: EvidenceStore, max_events: int = 100_000) -> None:
        self.store = store
        self.max_events = max_events

    def scan_jsonl(self, content: bytes, path: str = "telemetry.jsonl") -> TelemetryScanResult:
        return self.scan_files([(path, content)])

    def scan_files(self, files: list[tuple[str, bytes]]) -> TelemetryScanResult:
        """Scan several JSONL files as one stream, so reuse across runs or hosts is seen."""
        if sum(len(content) for _, content in files) > 20 * 1024 * 1024:
            raise TelemetryRejected("telemetry exceeds 20 MiB limit")
        numbered: list[tuple[str, int, str]] = []
        for path, content in files:
            try:
                lines = content.decode("utf-8").splitlines()
            except UnicodeDecodeError as exc:
                raise TelemetryRejected("telemetry must be UTF-8 JSONL") from exc
            numbered.extend((path, number, line) for number, line in enumerate(lines, 1))

        started = time.perf_counter()
        scan_id = f"TS-{uuid4().hex[:12]}"
        seen: dict[tuple[str, str], tuple[TelemetryEvent, str, int]] = {}
        findings: list[Finding] = []
        events = with_lifetime = 0
        rng_events: dict[str, tuple[dict, str, int]] = {}
        for path, line_number, line in numbered:
            if not line.strip():
                continue
            events += 1
            if events > self.max_events:
                raise TelemetryRejected("telemetry event budget exceeded")
            try:
                raw = json.loads(line)
                if not isinstance(raw, dict):
                    raise TelemetryRejected(f"line {line_number}: object required")
                forbidden = RAW_FIELDS & set(raw)
                if forbidden:
                    raise TelemetryRejected(f"line {line_number}: raw secret fields are forbidden")
                if "value_fingerprint" in raw:  # key/nonce/token state schema (D1)
                    state = RngEvent.model_validate(raw).model_dump(mode="json",
                                                                    exclude_none=True)
                    if state["event_id"] in rng_events:
                        raise TelemetryRejected(f"line {line_number}: duplicate event_id")
                    rng_events[state["event_id"]] = (state, path, line_number)
                    with_lifetime += bool(raw.get("lifecycle_state") or raw.get("expires_at"))
                    continue
                event = TelemetryEvent.model_validate(raw)
            except (json.JSONDecodeError, ValidationError) as exc:
                raise TelemetryRejected(f"line {line_number}: invalid telemetry schema") from exc

            pair = (event.key_fingerprint, event.nonce_fingerprint)
            previous = seen.get(pair)
            if previous is None:
                seen[pair] = (event, path, line_number)
                continue
            prior_event, prior_path, prior_line = previous
            rule = RULES["KN004"]
            findings.append(
                Finding(
                    scan_id=scan_id,
                    rule_id=rule.rule_id,
                    category=rule.category,
                    cwe_id=rule.cwe_id,
                    severity=rule.severity,
                    confidence=rule.confidence,
                    status=rule.default_status,
                    location=Location(path=path, line=line_number, column=0),
                    evidence={
                        "reason_codes": ["KEY_NONCE_PAIR_REPEATED"],
                        "first_event_id": prior_event.event_id,
                        "first_line": prior_line,
                        "files": sorted({prior_path, path}),
                        "duplicate_event_id": event.event_id,
                        "algorithm": event.algorithm,
                        "source_ids": sorted({prior_event.source_id, event.source_id}),
                    },
                    recommendation=rule.recommendation,
                )
            )

        findings.extend(self._state_findings(scan_id, rng_events))
        summary = ScanSummary(
            scan_id=scan_id,
            status="completed",
            file_count=len(files),
            finding_count=len(findings),
            elapsed_ms=int((time.perf_counter() - started) * 1000),
            analyzer_version=f"telemetry-{self.version}",
        )
        self.store.save_scan(summary, findings)
        digests = {path: "sha256:" + hashlib.sha256(content).hexdigest()
                   for path, content in files}
        states = [state for state, _, _ in rng_events.values()]
        sources: dict[str, set[tuple[str, str]]] = {}
        for state in states:
            sources.setdefault(state["device_id"], set()).add((state["boot_id"],
                                                               state["worker_id"]))
        self.store.save_scan_metadata(scan_id, {
            "kind": "telemetry", "tool_id": "metadata-correlation-detector",
            "target_digests": digests, "events": events,
            "events_without_key_lifetime": events - with_lifetime,
            "nonce_events": len(events_with_nonce(states)) + events - len(states),
            "restart_or_worker_seen": any(len(group) > 1 for group in sources.values()),
        })
        for finding in findings:
            self.store.add_evidence(
                finding.finding_id,
                EvidenceRecord(
                    run_id=scan_id,
                    target_digest=digests[finding.location.path],
                    tool_id="metadata-correlation-detector",
                    tool_version=self.version,
                    rule_id=finding.rule_id,
                    observed=finding.evidence,
                ),
            )
        return TelemetryScanResult(summary, findings, events)

    @staticmethod
    def _state_findings(scan_id: str,
                        events: dict[str, tuple[dict, str, int]]) -> list[Finding]:
        findings = []
        for hit in detect([event for event, _, _ in events.values()]):
            rule = RULES[hit.rule_id]
            lines = [events[i][2] for i in hit.event_ids]
            paths = [events[i][1] for i in hit.event_ids]
            findings.append(Finding(
                scan_id=scan_id, rule_id=rule.rule_id, category=rule.category,
                cwe_id=rule.cwe_id, severity=rule.severity, confidence=rule.confidence,
                status=(FindingStatus.DYNAMIC_CONFIRMED if hit.rule_id == "KN001"
                        else rule.default_status),
                location=Location(path=paths[-1], line=lines[-1], column=0),
                evidence={"reason_codes": [hit.reason], "event_ids": hit.event_ids,
                          "lines": lines, "files": sorted(set(paths)), **hit.context},
                recommendation=rule.recommendation))
        return findings
