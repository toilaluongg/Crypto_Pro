"""Capture (pcap/pcapng) pentest scan: parse → reassemble → dissect → detect → evidence."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

from ..config import Settings
from ..evidence import Fingerprinter
from ..models import EvidenceRecord, Finding, ScanSummary
from ..storage import EvidenceStore
from .detectors import FindingBuilder, detect_application, detect_tls
from .http import looks_like_http, pair_exchanges, parse_http_stream
from .ingest import CaptureBundle, load_capture_uploads
from .observations import Context, Extractor
from .reader import ReadStats, read_segments
from .reassembly import Connection, HalfStream, reassemble
from .tls_session import KeyLog, TlsSession, analyze_tls, is_tls_connection

VERSION = "0.1.0"
TOOL_ID = "capture-protocol-analyzer"


@dataclass
class CaptureStats:
    files: int = 0
    packets: int = 0
    tcp_connections: int = 0
    http_connections: int = 0
    tls_sessions: int = 0
    tls_decrypted: int = 0
    tls_not_decrypted: int = 0
    keylog_provided: bool = False
    stream_gaps: int = 0
    topology_roles: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass(frozen=True)
class CaptureScanResult:
    summary: ScanSummary
    findings: list[Finding]
    stats: CaptureStats
    file_digests: dict[str, str]


class CaptureScanService:
    version = VERSION

    def __init__(self, settings: Settings, store: EvidenceStore | None) -> None:
        self.settings = settings
        self.store = store

    def scan_uploads(self, items: list[tuple[str, bytes]]) -> CaptureScanResult:
        return self.scan_bundle(load_capture_uploads(items, self.settings))

    def scan_bundle(self, bundle: CaptureBundle) -> CaptureScanResult:
        started = time.perf_counter()
        scan_id = f"CS-{uuid4().hex[:12]}"
        stats = CaptureStats(files=len(bundle.files), keylog_provided=bundle.keylog is not None)
        keylog = KeyLog(bundle.keylog)
        bundle.wipe_keylog()
        fingerprinter = Fingerprinter()  # per-scan HMAC key, never persisted
        extractor = Extractor(fingerprinter)
        sessions: list[TlsSession] = []
        file_digests = {
            item.path: "sha256:" + hashlib.sha256(item.data).hexdigest() for item in bundle.files
        }
        read_stats = ReadStats()
        try:
            for capture in bundle.files:
                segments = read_segments(
                    capture, self.settings.max_capture_packets, read_stats
                )
                for conn in reassemble(segments, self.settings.max_flow_bytes):
                    stats.tcp_connections += 1
                    stats.stream_gaps += conn.to_server.gaps + conn.to_client.gaps
                    self._dissect(conn, keylog, extractor, sessions, stats)
        finally:
            keylog.wipe()
        stats.packets = read_stats.packets
        stats.warnings = read_stats.warnings[:50]
        stats.topology_roles = dict(sorted(bundle.topology.items()))

        builder = FindingBuilder()
        detect_tls(sessions, fingerprinter, builder)
        detect_application(extractor.result, builder)
        findings = builder.findings(scan_id)
        summary = ScanSummary(
            scan_id=scan_id,
            status="completed_with_warnings" if stats.warnings else "completed",
            file_count=len(bundle.files),
            finding_count=len(findings),
            elapsed_ms=int((time.perf_counter() - started) * 1000),
            analyzer_version=f"capture-{self.version}",
        )
        if self.store is not None:
            self._persist(summary, findings, file_digests, stats)
        return CaptureScanResult(summary, findings, stats, file_digests)

    def _dissect(
        self,
        conn: Connection,
        keylog: KeyLog,
        extractor: Extractor,
        sessions: list[TlsSession],
        stats: CaptureStats,
    ) -> None:
        if is_tls_connection(conn):
            session = analyze_tls(conn, keylog)
            sessions.append(session)
            stats.tls_sessions += 1
            if session.decrypt_status == "decrypted":
                stats.tls_decrypted += 1
                assert session.plaintext_to_server is not None
                assert session.plaintext_to_client is not None
                self._http(conn, session.plaintext_to_server, session.plaintext_to_client,
                           "tls-decrypted", extractor, stats)
            else:
                stats.tls_not_decrypted += 1
            return
        if looks_like_http(conn.to_server.data):
            self._http(conn, conn.to_server, conn.to_client, "cleartext", extractor, stats)

    @staticmethod
    def _http(
        conn: Connection,
        to_server: HalfStream,
        to_client: HalfStream,
        transport: str,
        extractor: Extractor,
        stats: CaptureStats,
    ) -> None:
        requests = [m for m in parse_http_stream(to_server) if m.is_request]
        responses = [m for m in parse_http_stream(to_client) if not m.is_request]
        if not requests:
            return
        stats.http_connections += 1
        for request, response in pair_exchanges(requests, responses):
            base = Context(
                file=conn.file,
                flow=conn.flow,
                server=f"{conn.server[0]}:{conn.server[1]}",
                transport=transport,
                frame=request.frame,
                ts=request.ts,
                path=(request.path or "").split("?", 1)[0],
            )
            extractor.add_exchange(request, response, base)

    def _persist(
        self,
        summary: ScanSummary,
        findings: list[Finding],
        file_digests: dict[str, str],
        stats: CaptureStats,
    ) -> None:
        assert self.store is not None
        self.store.save_scan(summary, findings)
        bundle_digest = "sha256:" + hashlib.sha256(
            "\n".join(f"{k}={v}" for k, v in sorted(file_digests.items())).encode()
        ).hexdigest()
        for finding in findings:
            files = finding.evidence.get("files", [])
            self.store.add_evidence(
                finding.finding_id,
                EvidenceRecord(
                    run_id=summary.scan_id,
                    target_digest=bundle_digest,
                    tool_id=TOOL_ID,
                    tool_version=self.version,
                    rule_id=finding.rule_id,
                    observed={
                        **finding.evidence,
                        "capture_digests": {f: file_digests[f] for f in files if f in file_digests},
                        "keylog_provided": stats.keylog_provided,
                        "tls_sessions_not_decrypted": stats.tls_not_decrypted,
                    },
                ),
            )
