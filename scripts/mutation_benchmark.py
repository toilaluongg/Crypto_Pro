"""Mutation benchmark on real code: replace each secure-random call with a predictable value.

For every project folder under SRC, each call to a secure random source in non-test code
(os.urandom, secrets.token_bytes, get_random_bytes, *.generate_key) is replaced, one at a time,
by an all-zero value of the same size (b"\\x00" * size). The whole project is rescanned and the
mutant counts as detected when a key/nonce finding appears that the unmutated project did not
have. Misses are listed with their call site so they can be classified by hand (for example: a
salt, token or padding that is not a key or nonce is out of scope for KN001/KN003).

Parses only (AST); never imports or runs the scanned code.
Usage: python -I scripts/mutation_benchmark.py SRC [OUT.json] [--jobs 4]
With --list it prints the sites only, so scope can be labelled before any result is known.
"""
from __future__ import annotations

import argparse
import ast
import json
import tempfile
import warnings
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from functools import lru_cache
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


def load(project: Path) -> dict[str, str]:
    files = [p for p in sorted(project.rglob("*.py")) if p.is_file() and "__pycache__" not in p.parts]
    return {p.relative_to(project).as_posix(): p.read_text("utf-8", "replace") for p in files}


def project_sites(texts: dict[str, str]) -> list[tuple[str, ast.Call]]:
    found = []
    for path, text in texts.items():
        if not is_test(path):
            try:
                found.extend((path, call) for call in sites(text))
            except (SyntaxError, ValueError):
                continue
    return found


def context(text: str, line: int, around: int = 9) -> str:
    return "\n".join(text.splitlines()[max(0, line - around - 1):line + around])


@lru_cache(maxsize=1)
def baseline(folder: str) -> tuple[dict[str, str], frozenset]:
    texts = load(Path(folder))
    return texts, frozenset(scan([SourceFile(k, v) for k, v in texts.items()]))


def run_one(job: tuple[str, str, int, int]) -> dict[str, object]:
    folder, path, line, column = job
    texts, base = baseline(folder)
    call = next(c for c in sites(texts[path]) if (c.lineno, c.col_offset) == (line, column))
    mutated = {**texts, path: mutate(texts[path], call)}
    new = scan([SourceFile(k, v) for k, v in mutated.items()]) - base
    return {"project": Path(folder).name, "file": path, "line": line, "column": column,
            "code": texts[path].splitlines()[line - 1].strip()[:160], "detected": bool(new),
            "findings": sorted({f"{r}@{p}:{n} {','.join(c)}" for r, p, n, c in new})}


def main() -> None:
    warnings.simplefilter("ignore", SyntaxWarning)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("src", type=Path, help="folder with one sub-folder per project")
    parser.add_argument("out", type=Path, nargs="?")
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--max-files", type=int, default=2000, help="skip larger projects")
    parser.add_argument("--list", action="store_true",
                        help="only list the sites with their code, to label scope before scanning")
    args = parser.parse_args()
    jobs, projects, listed = [], {}, []
    for project in sorted(p for p in args.src.iterdir() if p.is_dir()):
        texts = load(project)
        found = project_sites(texts) if len(texts) <= args.max_files else []
        projects[project.name] = {"files": len(texts), "mutants": len(found)}
        jobs.extend((str(project), path, c.lineno, c.col_offset) for path, c in found)
        listed.extend({"project": project.name, "file": path, "line": c.lineno,
                       "column": c.col_offset, "context": context(texts[path], c.lineno)}
                      for path, c in found)
    if args.list:
        report: dict[str, object] = {"projects": projects, "sites": listed}
    else:
        with ProcessPoolExecutor(args.jobs) as pool:  # neighbours share a cached baseline scan
            mutants = list(pool.map(run_one, jobs, chunksize=4))
        report = {"projects": projects, "mutants": mutants,
                  "detected": sum(bool(m["detected"]) for m in mutants), "total": len(mutants)}
    text = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)


if __name__ == "__main__":
    main()
