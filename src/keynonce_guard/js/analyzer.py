"""JavaScript/TypeScript source → findings, with the rules, evidence and gate of the other languages."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import cache

from tree_sitter import Node

from ..models import Confidence, Finding, FindingStatus, Location
from ..rules import RULES
from .facts import annotate, code_role, one_per_build
from .interpreter import Frame, Interpreter
from .memory import Memory
from .node_crypto import Library
from .program import Program

VERSION = "0.2.1"
TOOL_ID = "node-crypto-analyzer"
_ALGORITHM = re.compile(r"[A-Za-z0-9/_.+-]{1,48}")
# an operation that uses a derived key says more than the derivation itself
_DERIVES = {"derive", "leaves"}


@dataclass
class JsResult:
    findings: list[Finding] = field(default_factory=list)
    syntax_errors: list[tuple[str, int]] = field(default_factory=list)
    incomplete: list[str] = field(default_factory=list)
    without_calls: int = 0
    nodes: int = 0
    analyzed: list[str] = field(default_factory=list)
    skipped: dict[str, int] = field(default_factory=dict)
    unread: list[str] = field(default_factory=list)  # the node budget ended before these

# `isSupported()`, `selfTest()`: encrypts a fixed block to see whether that works
_PROBES = re.compile(r"^(?:is|has|check|detect)\w*[sS]upport|^supports[A-Z]|self_?[tT]est|^bench(?:mark)?(?:[A-Z_]|$)")


class JsAnalyzer:
    version = VERSION

    def analyze(self, files: list[tuple[str, str]], scan_id: str, max_nodes: int) -> JsResult:
        result = JsResult()
        program = Program()
        original = {}
        chosen = program.choose(files)
        # tests last, so a large project gives a partial answer about its product code
        chosen.sort(key=lambda f: code_role(f[0], "", "") != "product")
        for path, source in chosen:
            if program.nodes > max_nodes:
                result.unread.append(path)
                continue
            original[path.replace("\\", "/")] = path
            line = program.add(path, source)
            result.analyzed.append(path)
            if line is not None:
                result.syntax_errors.append((path, line))
        program.link()
        result.nodes, result.skipped = program.nodes, dict(program.skipped)
        found: dict[tuple, Finding] = {}

        @cache
        def role(path: str) -> str:
            return code_role(path, "", program.modules[path].text)

        def report(it: Interpreter, rule_id: str, reason: str, api: str, node: Node, frame: Frame,
                   facts: dict, partial: bool = False, **extra: object) -> dict:
            path, line = original[frame.module.path], node.start_point[0] + 1
            key = (rule_id, reason, path, line)
            if any(_PROBES.search(f.name or "") for f in it.frames):
                return {}  # asks the engine what it can do; the values protect nothing
            callers = {role(p) for p, _ in it.sites} | {role(it.frames[0].module.path)
                                                        if it.frames else "product"}
            if key in found:
                known = found[key].evidence["facts"]
                known["does"] = sorted({*known.get("does", ()), *facts.get("does", ())})
                return known
            rule = RULES[rule_id]
            extra = {k: v for k, v in extra.items() if v is not None}
            algorithm = extra.get("algorithm")
            if algorithm is not None and not _ALGORITHM.fullmatch(str(algorithm)):
                extra["algorithm"] = "unrecognised"
            confidence = rule.confidence
            if partial and confidence == Confidence.HIGH:
                confidence = Confidence.MEDIUM  # bad on some path only
            status = FindingStatus.NEEDS_REVIEW if reason.endswith((
                "FROM_CONFIGURATION", "ONCE_PER_PROCESS")) else rule.default_status
            sites = [f"{p}:{n}" for p, n in it.sites[-3:] if (p, n) != (frame.module.path, line)]
            # a value that only a test hands over says nothing about the product
            given = next((r for r in ("test", "example") if r in callers), "product")
            facts = {"code": given, "does": [], **facts}
            found[key] = Finding(
                scan_id=scan_id, rule_id=rule_id, category=rule.category, cwe_id=rule.cwe_id,
                severity=rule.severity, confidence=confidence, status=status,
                location=Location(path=path, line=line, column=node.start_point[1]),
                evidence={"reason_codes": [reason], "language": "javascript", "api": api,
                          "function": frame.name, "depends_on_path": partial, "facts": facts,
                          **({"called_from": sites} if sites else {}), **extra},
                recommendation=rule.recommendation)
            return found[key].evidence["facts"]

        memory = Memory(program, {p for p in program.modules if role(p) == "test"})
        library = Library(report)
        machine = Interpreter(program, library, lambda p: role(p) in ("test", "example"), memory)
        machine.run()
        library.flush()
        result.incomplete = machine.incomplete
        result.without_calls = machine.without_calls
        findings = sorted(self._once(list(found.values())), key=lambda f: (
            f.location.path, f.location.line, f.rule_id, f.evidence["reason_codes"]))
        annotate(program, original, findings)
        result.findings = one_per_build(findings)
        return result

    @staticmethod
    def _once(findings: list[Finding]) -> list[Finding]:
        """A fixed password that reaches a cipher through a KDF is one weakness: keep the cipher."""
        used = {f.location.path for f in findings if f.rule_id == "KN001"
                and set(f.evidence["facts"]["does"]) - _DERIVES}
        return [f for f in findings if f.rule_id != "KN001" or f.location.path not in used
                or set(f.evidence["facts"]["does"]) - _DERIVES]
