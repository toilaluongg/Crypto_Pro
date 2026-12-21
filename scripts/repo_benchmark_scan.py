"""Scan every project folder under SRC with KeyNonce Guard and print findings as JSON.

Parses only (AST); never imports or runs the scanned code. Usage: python -I scripts/repo_benchmark_scan.py SRC
"""
import json
import sys
import tempfile
import time
from dataclasses import replace
from pathlib import Path

from keynonce_guard.config import Settings
from keynonce_guard.ingest import SourceFile
from keynonce_guard.service import ScanService
from keynonce_guard.storage import EvidenceStore

root = Path(sys.argv[1]); out = {}
for proj in sorted(root.iterdir()):
    files = [p for p in sorted(proj.rglob("*.py")) if "__pycache__" not in p.parts]
    sources = [SourceFile(p.relative_to(proj).as_posix(), p.read_text("utf-8", "replace")) for p in files]
    d = Path(tempfile.mkdtemp())
    s = replace(Settings.from_env(), db_path=d / "db.sqlite", max_python_files=1000, max_ast_nodes=5_000_000)
    t = time.perf_counter()
    r = ScanService(s, EvidenceStore(s.db_path)).scan_sources(sources)
    out[proj.name] = {"files": len(sources), "parse_errors": len(r.parse_errors),
                      "elapsed_s": round(time.perf_counter() - t, 2),
                      "findings": [{"rule": f.rule_id, "path": f.location.path, "line": f.location.line,
                                    "reasons": f.evidence.get("reason_codes"),
                                    "ctx": {k: v for k, v in f.evidence.items() if k in ("api","name","defined_in","via_function","returned_by","key_identity","purposes")}}
                                   for f in r.findings]}
print(json.dumps(out, indent=1))
