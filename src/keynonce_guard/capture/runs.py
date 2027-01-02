"""Assign uploaded capture files to runs of the program under test.

Many files are not many runs. A file gets a run id only when the bundle says so, in this order:

1. ``runs.json`` manifest: ``{"runs": {"run-1": ["a.pcapng", ...]}}``.
2. Directory: the first path component below the directories all files share
   (``run1/client.pcapng``, ``run1/server.pcapng``, ``run2/...``).
3. File name token: ``run-3``, ``run_03``, ``lan2`` (Vietnamese "lần") before ``-``, ``_`` or ``.``.

Otherwise the file stays unassigned and the report says the run count is unknown.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any

RUNS_MANIFEST = "runs.json"
RUN_TOKEN = re.compile(r"(?:^|[_\-.\s])(run|lan|lần)[_\-\s]?(\d{1,4})(?=[_\-.\s]|$)",
                       re.IGNORECASE)
RUN_ID = re.compile(r"^[\w.\-]{1,64}$")


class RunManifestError(ValueError):
    pass


def parse_runs_manifest(data: bytes) -> dict[str, str]:
    """Return file path (or base name) -> run id."""
    if len(data) > 256 * 1024:
        raise RunManifestError("runs.json vượt 256 KiB")
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RunManifestError("runs.json phải là JSON UTF-8") from exc
    runs = doc.get("runs") if isinstance(doc, dict) else None
    if not isinstance(runs, dict) or not runs:
        raise RunManifestError('runs.json cần dạng {"runs": {"run-1": ["a.pcapng"]}}')
    mapping: dict[str, str] = {}
    for run_id, files in runs.items():
        if not isinstance(run_id, str) or not RUN_ID.match(run_id):
            raise RunManifestError(f"run id không hợp lệ: {str(run_id)[:40]!r}")
        if not isinstance(files, list) or not all(isinstance(f, str) for f in files):
            raise RunManifestError(f"{run_id}: danh sách tệp phải là list chuỗi")
        for name in files:
            if name in mapping and mapping[name] != run_id:
                raise RunManifestError(f"{name} thuộc hai lần chạy")
            mapping[name] = run_id
    return mapping


def _common_dirs(paths: list[str]) -> int:
    parts = [p.split("/")[:-1] for p in paths]
    depth = 0
    while parts and all(len(p) > depth for p in parts) and \
            len({p[depth] for p in parts}) == 1:
        depth += 1
    return depth


def assign_runs(paths: Iterable[str], manifest: dict[str, str] | None = None
                ) -> tuple[dict[str, str | None], dict[str, str]]:
    """Return (path -> run id or None, path -> method)."""
    paths = list(paths)
    runs: dict[str, str | None] = {}
    method: dict[str, str] = {}
    depth = _common_dirs(paths)
    for path in paths:
        base = path.rsplit("/", 1)[-1]
        if manifest and (path in manifest or base in manifest):
            runs[path], method[path] = manifest.get(path) or manifest[base], "manifest"
            continue
        below = path.split("/")[depth:-1]
        if below:
            runs[path], method[path] = below[0], "directory"
            continue
        match = RUN_TOKEN.search(base.rsplit(".", 1)[0] if "." in base else base)
        if match:
            runs[path], method[path] = f"run-{int(match.group(2))}", "filename"
            continue
        runs[path], method[path] = None, "unassigned"
    return runs, method


def summarize_runs(runs: dict[str, str | None], method: dict[str, str],
                   file_packets: dict[str, int], findings: list[Any],
                   duplicates: dict[str, str], unit: str = "packets",
                   file_times: dict[str, list[float]] | None = None) -> dict[str, Any]:
    """Per-run statistics plus which findings repeat across runs.

    ``unit`` names the per-file count (``packets`` for captures, ``events`` for audit logs) so
    capture and log scans of the same bundle share one run vocabulary.
    """
    per_run: dict[str, dict[str, Any]] = {}
    for path, run in sorted(runs.items()):
        if run is None:
            continue
        entry = per_run.setdefault(run, {"files": [], unit: 0, "finding_ids": []})
        entry["files"].append(path)
        entry[unit] += file_packets.get(path, 0)
        span = (file_times or {}).get(path)
        if span:  # epoch seconds of the first and last packet/event seen in this run
            old = entry.get("time_range")
            entry["time_range"] = ([min(old[0], span[0]), max(old[1], span[1])] if old
                                   else [span[0], span[1]])
    unassigned = sorted(p for p, r in runs.items() if r is None)
    presence: dict[str, list[str]] = {}
    for finding in findings:
        files = finding.evidence.get("files") or [finding.location.path]
        found_in = sorted({runs[f] for f in files if runs.get(f)})
        finding.evidence["runs"] = found_in
        presence[finding.finding_id] = found_in
        for run in found_in:
            per_run[run]["finding_ids"].append(finding.finding_id)
    run_count = len(per_run)
    identified = run_count > 0 and not unassigned
    return {
        "run_count": run_count,
        "run_count_status": ("identified" if identified else
                             "partial" if run_count else "unknown"),
        "methods": sorted({m for m in method.values() if m != "unassigned"}),
        "runs": per_run,
        "unassigned_files": unassigned,
        "duplicate_files": duplicates,
        "findings_in_every_run": sum(1 for r in presence.values()
                                     if run_count > 1 and len(r) == run_count),
        "findings_in_some_runs": sum(1 for r in presence.values()
                                     if 0 < len(r) < run_count),
        "unit": unit,
        "note": "Phân tích chéo (ví dụ nonce lặp) vẫn chạy trên toàn bộ tệp; lần chạy chỉ dùng để "
                "quy kết nguồn và đếm lặp lại. Nhiều tệp không đồng nghĩa nhiều lần chạy.",
    }
