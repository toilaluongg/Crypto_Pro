from __future__ import annotations

import ast
import re
import time
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from uuid import uuid4

from . import misuse
from .analyzer import CryptoAnalyzer, ModuleExports, digest_source, import_index, parse_module
from .config import Settings
from .ingest import JS_SUFFIXES, SOLIDITY_SUFFIXES, SourceFile, load_upload
from .java.analyzer import TOOL_ID as JAVA_TOOL_ID
from .java.analyzer import JavaAnalyzer
from .js.analyzer import TOOL_ID as JS_TOOL_ID
from .js.analyzer import JsAnalyzer
from .models import EvidenceRecord, Finding, FindingStatus, Location, ScanSummary
from .rules import RULES
from .source_facts import annotate_java, code_role, iv_set_by, note_project
from .storage import EvidenceStore

PYTHON_TOOL_ID = "python-ast-analyzer"
MISUSE_TOOL_ID, MISUSE_VERSION = "crypto-misuse-patterns", "0.3.0"
_TOOLS = {".java": JAVA_TOOL_ID, **dict.fromkeys(JS_SUFFIXES, JS_TOOL_ID),
          **dict.fromkeys(SOLIDITY_SUFFIXES, MISUSE_TOOL_ID)}  # contracts: patterns only


def tool_for(path: str) -> str:
    """The analyzer that reads a source file, by its suffix."""
    return _TOOLS.get("." + path.lower().rpartition(".")[2], PYTHON_TOOL_ID)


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
        self.js = JsAnalyzer()

    def version_for(self, path: str) -> str:
        if tool_for(path) == MISUSE_TOOL_ID:
            return MISUSE_VERSION
        return {JAVA_TOOL_ID: self.java, JS_TOOL_ID: self.js}.get(
            tool_for(path), self.analyzer).version

    def scan_upload(self, filename: str, content: bytes) -> ScanResult:
        notes: list[tuple[str, str]] = []
        skipped: Counter = Counter()
        sources = load_upload(filename, content, self.settings, notes, skipped)
        return self.scan_sources(sources, notes, skipped)

    def scan_sources(self, sources: list[SourceFile],
                     notes: Iterable[tuple[str, str]] = (),
                     skipped: Counter | None = None) -> ScanResult:
        """`notes`: files of the upload that could not be read, reported as not analysed.
        `skipped`: how many JavaScript files were left out because they are installed packages."""
        try:
            return self._scan_sources(sources, notes, skipped or Counter())
        finally:
            parse_module.cache_clear()  # do not keep uploaded source in memory after the scan

    def _within_budget(self, sources: list[SourceFile],
                       parse_errors: list[dict[str, str | int]]) -> tuple[list[SourceFile], int]:
        """The files to analyse. Past the budget the rest is listed as not analysed, tests first,
        so a large repository gives a partial answer that says what it left out."""
        sizes: dict[str, int] = {}
        for source in sources:
            try:
                sizes[source.path] = sum(1 for _ in ast.walk(parse_module(source.text,
                                                                         source.path)))
            except SyntaxError as exc:
                parse_errors.append({"path": source.path, "line": exc.lineno or 1,
                                     "message": "Không thể parse cú pháp Python"})
            except (ValueError, RecursionError, MemoryError):
                parse_errors.append({"path": source.path, "line": 1, "message":
                                     "Mã lồng quá sâu, không phân tích được"})
        total, chosen = 0, set()
        for path in sorted(sizes, key=lambda p: bool(re.search(r"(?:^|/)tests?(?:/|_)|_test", p))):
            if total + sizes[path] <= self.settings.max_ast_nodes:
                total += sizes[path]
                chosen.add(path)
            else:
                parse_errors.append({"path": path, "line": 1, "message":
                                     "Hết ngân sách phân tích, chưa đọc tệp này"})
        return [s for s in sources if s.path in chosen], total

    def _scan_sources(self, sources: list[SourceFile],
                      notes: Iterable[tuple[str, str]], skipped: Counter) -> ScanResult:
        started = time.perf_counter()
        scan_id = f"S-{uuid4().hex[:12]}"
        findings: list[Finding] = []
        parse_errors: list[dict[str, str | int]] = [
            {"path": path, "line": 1, "message": message} for path, message in notes]
        source_digests = {s.path: digest_source(s.text) for s in sources}
        file_count = len(sources)
        findings.extend(_misuses(sources, scan_id))
        java_files = [(s.path, s.text) for s in sources if tool_for(s.path) == JAVA_TOOL_ID]
        js_files = [(s.path, s.text) for s in sources if tool_for(s.path) == JS_TOOL_ID]
        sources = [s for s in sources if tool_for(s.path) == PYTHON_TOOL_ID]
        sources, total_nodes = self._within_budget(sources, parse_errors)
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
                findings.extend(self.analyzer.analyze(source.text, source.path, scan_id,
                                                      imports, purposes))
            except (ValueError, RecursionError):
                parse_errors.append({"path": source.path, "line": 1, "message":
                                     "Mã lồng quá sâu, không phân tích được"})
        note_project({s.path: parse_module(s.text, s.path) for s in sources}, findings)
        coverage: dict[str, int] = {}
        if java_files:
            java = self.java.analyze(java_files, scan_id, self.settings.max_ast_nodes - total_nodes)
            for path, text in java_files:
                annotate_java(text, path, java.findings)
            findings.extend(java.findings)
            parse_errors.extend({"path": path, "line": line, "message":
                                 "Lỗi cú pháp Java; phần đọc được vẫn được phân tích"}
                                for path, line in java.syntax_errors)
            parse_errors.extend({"path": item.rsplit(":", 1)[0], "line": 1, "message":
                                 f"Chưa đọc hết {item.rsplit(':', 1)[-1]}: hết ngân sách hoặc gặp dạng mã chưa hỗ trợ"}
                                for item in java.incomplete)
            parse_errors.extend({"path": path, "line": 1, "message":
                                 "Hết ngân sách phân tích, chưa đọc tệp này"} for path in java.unread)
            coverage = {"java_files": len(java_files) - len(java.unread),
                        "java_entry_points_without_calls": java.without_calls}
        if js_files:
            js = self.js.analyze(js_files, scan_id, self.settings.max_ast_nodes)
            findings.extend(js.findings)
            parse_errors.extend({"path": path, "line": line, "message":
                                 "Lỗi cú pháp JavaScript/TypeScript; phần đọc được vẫn được phân tích"}
                                for path, line in js.syntax_errors)
            parse_errors.extend({"path": item.rsplit(":", 1)[0], "line": 1, "message":
                                 f"Chưa đọc hết {item.rsplit(':', 1)[-1]}: hết ngân sách hoặc gặp dạng mã chưa hỗ trợ"}
                                for item in js.incomplete)
            parse_errors.extend({"path": path, "line": 1, "message":
                                 "Hết ngân sách phân tích, chưa đọc tệp này"} for path in js.unread)
            coverage |= {"js_files": len(js.analyzed),
                         "js_entry_points_without_calls": js.without_calls,
                         "js_files_skipped": dict(Counter(js.skipped) + skipped)}
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        summary = ScanSummary(
            scan_id=scan_id,
            status="completed_with_parse_errors" if parse_errors else "completed",
            file_count=file_count,
            finding_count=len(findings),
            elapsed_ms=elapsed_ms,
            analyzer_version=(self.analyzer if sources or not java_files + js_files
                              else self.java if java_files else self.js).version,
        )
        self.store.save_scan(summary, findings)
        self.store.save_scan_metadata(scan_id, {
            "kind": "source", "tool_id": "+".join([*([PYTHON_TOOL_ID] if sources else []),
                                 *([MISUSE_TOOL_ID] if any(f.evidence.get("tool") == MISUSE_TOOL_ID
                                                           for f in findings) else []),
                                 *([JAVA_TOOL_ID] if java_files else []),
                                 *([JS_TOOL_ID] if js_files else [])]),
            "target_digests": source_digests, "parse_errors": len(parse_errors), **coverage,
        })
        for finding in findings:
            observed = {
                "path": finding.location.path,
                "line": finding.location.line,
                "rule_id": finding.rule_id,
                **finding.evidence,
            }
            record = EvidenceRecord(
                run_id=scan_id,
                target_digest=source_digests[finding.location.path],
                tool_id=(MISUSE_TOOL_ID if finding.evidence.get("tool") == MISUSE_TOOL_ID
                         else tool_for(finding.location.path)),
                tool_version=(MISUSE_VERSION if finding.evidence.get("tool") == MISUSE_TOOL_ID
                              else self.version_for(finding.location.path)),
                rule_id=finding.rule_id,
                observed=observed,
            )
            self.store.add_evidence(finding.finding_id, record)
        return ScanResult(summary, findings, parse_errors)


def _misuses(sources: list[SourceFile], scan_id: str) -> list[Finding]:
    """One-line misuses (misuse.py) in every file, whatever engine reads it and within any budget:
    a pattern costs one pass over the text."""
    out = []
    for source in sources:
        for item in misuse.scan(source.path, source.text):
            rule = RULES[item.rule_id]
            out.append(Finding(
                scan_id=scan_id, rule_id=rule.rule_id, category=rule.category, cwe_id=rule.cwe_id,
                severity=rule.severity, confidence=rule.confidence,
                status=(FindingStatus.NEEDS_REVIEW if item.reason in misuse.TO_REVIEW
                        else FindingStatus.STATIC_SUSPICION),
                location=Location(path=item.path, line=item.line, column=0),
                evidence={"reason_codes": [item.reason], "tool": MISUSE_TOOL_ID,
                          **({"runs_only_when": item.guarded} if item.guarded else {}),
                          "language": misuse.language(item.path),
                          "facts": {"code": code_role(item.path), "does": [], **(
                              {"protocol": name} if item.reason == "IV_TAKEN_FROM_KEY" and (
                                  name := iv_set_by(item.path, source.text, [])) else {})}},
                recommendation=rule.recommendation))
    return out
