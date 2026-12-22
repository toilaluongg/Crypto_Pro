from __future__ import annotations

import ast
import time
from dataclasses import dataclass
from uuid import uuid4

from .analyzer import CryptoAnalyzer, ModuleExports, digest_source, import_index, parse_module
from .config import Settings
from .ingest import SourceFile, load_upload
from .java.analyzer import TOOL_ID as JAVA_TOOL_ID
from .java.analyzer import JavaAnalyzer
from .models import EvidenceRecord, Finding, ScanSummary
from .storage import EvidenceStore


@dataclass(frozen=True)
class ScanResult:
    summary: ScanSummary
    findings: list[Finding]
    parse_errors: list[dict[str, str | int]]


class ScanService:
    def __init__(self, settings: Settings, store: EvidenceStore) -> None:
        self.settings = settings
        self.store = store
        self.analyzer = CryptoAnalyzer()
        self.java = JavaAnalyzer()

    def scan_upload(self, filename: str, content: bytes) -> ScanResult:
        sources = load_upload(filename, content, self.settings)
        return self.scan_sources(sources)

    def scan_sources(self, sources: list[SourceFile]) -> ScanResult:
        try:
            return self._scan_sources(sources)
        finally:
            parse_module.cache_clear()  # do not keep uploaded source in memory after the scan

    def _scan_sources(self, sources: list[SourceFile]) -> ScanResult:
        started = time.perf_counter()
        scan_id = f"S-{uuid4().hex[:12]}"
        findings: list[Finding] = []
        parse_errors: list[dict[str, str | int]] = []
        total_nodes = 0
        source_digests = {s.path: digest_source(s.text) for s in sources}
        file_count = len(sources)
        java_files = [(s.path, s.text) for s in sources if s.path.lower().endswith(".java")]
        sources = [s for s in sources if not s.path.lower().endswith(".java")]
        # pass 1: what each file exports (module constants, helper/wrapper summaries), so a key or
        # nonce defined in config.py and used in app.py is still traced. Two rounds let a wrapper
        # built on an imported helper be summarised too.
        imports: dict[str, tuple[str, object]] = {}
        for _ in range(2):
            exports: list[ModuleExports] = []
            for source in sources:
                try:
                    exports.append(self.analyzer.summarize(source.text, source.path, imports))
                except (SyntaxError, ValueError, RecursionError):
                    continue
            imports = import_index(exports)
        purposes: dict[str, set[str]] = {}
        for source in sources:
            try:
                tree = parse_module(source.text, source.path)
                total_nodes += sum(1 for _ in ast.walk(tree))
                if total_nodes > self.settings.max_ast_nodes:
                    raise ValueError("AST node budget exceeded")
                findings.extend(self.analyzer.analyze(source.text, source.path, scan_id,
                                                      imports, purposes))
            except SyntaxError as exc:
                parse_errors.append(
                    {
                        "path": source.path,
                        "line": exc.lineno or 1,
                        "message": "Không thể parse cú pháp Python",
                    }
                )
        coverage: dict[str, int] = {}
        if java_files:
            java = self.java.analyze(java_files, scan_id, self.settings.max_ast_nodes - total_nodes)
            findings.extend(java.findings)
            parse_errors.extend({"path": path, "line": line, "message":
                                 "Lỗi cú pháp Java; phần đọc được vẫn được phân tích"}
                                for path, line in java.syntax_errors)
            parse_errors.extend({"path": item.rsplit(":", 1)[0], "line": 1, "message":
                                 f"Hết ngân sách phân tích ở {item.rsplit(':', 1)[-1]}"}
                                for item in java.incomplete)
            coverage = {"java_files": len(java_files),
                        "java_entry_points_without_calls": java.without_calls}
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        summary = ScanSummary(
            scan_id=scan_id,
            status="completed_with_parse_errors" if parse_errors else "completed",
            file_count=file_count,
            finding_count=len(findings),
            elapsed_ms=elapsed_ms,
            analyzer_version=(self.analyzer if sources else self.java).version,
        )
        self.store.save_scan(summary, findings)
        self.store.save_scan_metadata(scan_id, {
            "kind": "source", "tool_id": "+".join([*(["python-ast-analyzer"] if sources else []),
                                 *([JAVA_TOOL_ID] if java_files else [])]),
            "target_digests": source_digests, "parse_errors": len(parse_errors), **coverage,
        })
        for finding in findings:
            observed = {
                "path": finding.location.path,
                "line": finding.location.line,
                "rule_id": finding.rule_id,
                **finding.evidence,
            }
            is_java = finding.location.path.lower().endswith(".java")
            record = EvidenceRecord(
                run_id=scan_id,
                target_digest=source_digests[finding.location.path],
                tool_id=JAVA_TOOL_ID if is_java else "python-ast-analyzer",
                tool_version=self.java.version if is_java else self.analyzer.version,
                rule_id=finding.rule_id,
                observed=observed,
            )
            self.store.add_evidence(finding.finding_id, record)
        return ScanResult(summary, findings, parse_errors)
