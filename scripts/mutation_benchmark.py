"""Mutation benchmark on real code: replace each secure-random call with a predictable value.

For every project folder under SRC, each call to a secure random source in non-test code
(os.urandom, secrets.token_bytes, get_random_bytes, *.generate_key) is replaced, one at a time,
by an all-zero value of the same size (b"\\x00" * size). The whole project is rescanned and the
mutant counts as detected when a key/nonce finding appears that the unmutated project did not
have. Misses are listed with their call site so they can be classified by hand (for example: a
salt, token or padding that is not a key or nonce is out of scope for KN001/KN003).

Parses only (AST); never imports or runs the scanned code.
Usage: python -I scripts/mutation_benchmark.py SRC [OUT.json]
"""
from __future__ import annotations

import ast
import json
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

from keynonce_guard.config import Settings
from keynonce_guard.ingest import SourceFile
from keynonce_guard.service import ScanService
from keynonce_guard.storage import EvidenceStore

RANDOM_CALLS = ("os.urandom", "urandom", "secrets.token_bytes", "token_bytes",
                "get_random_bytes", "Random.get_random_bytes")
KEY_NONCE_RULES = {"KN001", "KN002", "KN003", "KN006", "KN007", "KN008"}


def is_test(path: str) -> bool:
    parts = Path(path).parts
    name = parts[-1]
    return (bool({"tests", "test", "testing"} & set(parts[:-1])) or name.startswith("test_")
            or name.endswith("_test.py") or name == "conftest.py")


def dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{dotted(node.value)}.{node.attr}"
    return ""


def sites(text: str) -> list[ast.Call]:
    found = []
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Call):
            name = dotted(node.func)
            if name in RANDOM_CALLS or name.endswith((".generate_key", ".token_bytes")):
                found.append(node)
    return sorted(found, key=lambda n: (n.lineno, n.col_offset))


def mutate(text: str, call: ast.Call) -> str:
    lines = text.splitlines(keepends=True)
    start = sum(len(x) for x in lines[:call.lineno - 1]) + call.col_offset
    end = sum(len(x) for x in lines[:call.end_lineno - 1]) + call.end_col_offset
    size = ast.get_source_segment(text, call.args[0]) if call.args else "32"
    return f"{text[:start]}(b'\\x00' * ({size})){text[end:]}"


def scan(sources: list[SourceFile]) -> set[tuple]:
    folder = Path(tempfile.mkdtemp())
    settings = replace(Settings.from_env(), db_path=folder / "db.sqlite", ai_enabled=False,
                       max_python_files=2000, max_ast_nodes=10_000_000)
    result = ScanService(settings, EvidenceStore(settings.db_path)).scan_sources(sources)
    return {(f.rule_id, f.location.path, f.location.line,
             tuple(f.evidence.get("reason_codes", []))) for f in result.findings
            if f.rule_id in KEY_NONCE_RULES}


def main() -> None:
    root = Path(sys.argv[1])
    report: dict[str, object] = {"projects": {}, "mutants": []}
    for project in sorted(p for p in root.iterdir() if p.is_dir()):
        files = [p for p in sorted(project.rglob("*.py")) if "__pycache__" not in p.parts]
        texts = {p.relative_to(project).as_posix(): p.read_text("utf-8", "replace") for p in files}
        base = scan([SourceFile(k, v) for k, v in texts.items()])
        count = 0
        for path, text in texts.items():
            if is_test(path):
                continue
            try:
                calls = sites(text)
            except SyntaxError:
                continue
            for call in calls:
                mutated = dict(texts)
                mutated[path] = mutate(text, call)
                new = scan([SourceFile(k, v) for k, v in mutated.items()]) - base
                count += 1
                line = text.splitlines()[call.lineno - 1].strip()
                report["mutants"].append({
                    "project": project.name, "file": path, "line": call.lineno,
                    "code": line[:160], "detected": bool(new),
                    "findings": sorted({f"{r}@{p}:{n} {','.join(c)}" for r, p, n, c in new})})
        report["projects"][project.name] = {"files": len(texts), "mutants": count,
                                            "baseline_findings": len(base)}
    mutants = report["mutants"]
    report["detected"] = sum(m["detected"] for m in mutants)
    report["total"] = len(mutants)
    text = json.dumps(report, indent=2, ensure_ascii=False)
    if len(sys.argv) > 2:
        Path(sys.argv[2]).write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
