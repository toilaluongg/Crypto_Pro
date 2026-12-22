"""Java source → findings, using the same rules, evidence and gate as the Python analyzer."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from tree_sitter import Node

from ..models import Confidence, Finding, FindingStatus, Location
from ..rules import RULES
from .interpreter import Frame, Interpreter
from .jca import call
from .program import Program

VERSION = "0.2.0"
TOOL_ID = "java-jca-analyzer"
_ALGORITHM = re.compile(r"[A-Za-z0-9/_.+-]{1,48}")


@dataclass
class JavaResult:
    findings: list[Finding] = field(default_factory=list)
    syntax_errors: list[tuple[str, int]] = field(default_factory=list)
    incomplete: list[str] = field(default_factory=list)
    without_calls: int = 0
    nodes: int = 0


class JavaAnalyzer:
    version = VERSION

    def analyze(self, files: list[tuple[str, str]], scan_id: str, max_nodes: int) -> JavaResult:
        result = JavaResult()
        program = Program()
        for path, source in files:
            line = program.add(path, source)
            if line is not None:
                result.syntax_errors.append((path, line))
            if program.nodes > max_nodes:
                raise ValueError("AST node budget exceeded")
        result.nodes = program.nodes
        found: dict[tuple, Finding] = {}

        def report(rule_id: str, reason: str, api: str, node: Node, frame: Frame,
                   partial: bool = False, **extra: object) -> None:
            path, line = frame.cls.path, node.start_point[0] + 1
            key = (rule_id, reason, path, line)
            if key in found:
                return
            rule = RULES[rule_id]
            algorithm = extra.get("algorithm")
            if algorithm is not None and not _ALGORITHM.fullmatch(str(algorithm)):
                extra["algorithm"] = "unrecognised"
            status, confidence = rule.default_status, rule.confidence
            if reason.startswith("SEED_") and api.endswith("setSeed"):
                # on most providers setSeed adds to the existing seed instead of replacing it
                status, confidence = FindingStatus.NEEDS_REVIEW, Confidence.MEDIUM
            elif partial and confidence == Confidence.HIGH:
                confidence = Confidence.MEDIUM  # bad on some path only
            found[key] = Finding(
                scan_id=scan_id, rule_id=rule_id, category=rule.category, cwe_id=rule.cwe_id,
                severity=rule.severity, confidence=confidence, status=status,
                location=Location(path=path, line=line, column=node.start_point[1]),
                evidence={"reason_codes": [reason], "language": "java", "api": api,
                          "function": frame.name, "depends_on_path": partial, **extra},
                recommendation=rule.recommendation)

        machine = Interpreter(program, call, report)
        machine.run()
        result.incomplete = machine.incomplete
        result.without_calls = machine.without_calls
        result.findings = sorted(found.values(), key=lambda f: (
            f.location.path, f.location.line, f.rule_id, f.evidence["reason_codes"]))
        return result
