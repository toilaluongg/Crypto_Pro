"""Mixed evidence bundle: source, PCAPs, telemetry, audit logs, SBOM, config, keys in one upload.

The bundle is only a router plus a join. Each part goes to the analyser that already owns it
(capture, hunt, dependencies), is stored as its own scan with its own evidence chain and report,
and the bundle view joins the parts by run id. Nothing here decides a finding: the combined gate
is the worst gate of the parts, and the SBOM is version context, never counted as a run.
"""

from __future__ import annotations

import io
import json
import stat
import zipfile
from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

from .capture.ingest import classify as classify_capture
from .capture.runs import RUNS_MANIFEST, RunManifestError, assign_runs, parse_runs_manifest
from .capture.service import CaptureScanService
from .config import Settings
from .config_scan import ConfigScanService, scan_text
from .deps.inventory import InventoryError, parse_inventory
from .deps.service import DependencyScanService
from .hunt.service import HuntScanService
from .ingest import SOURCE_SUFFIXES, SourceFile, UploadRejected, _decode, _safe_path
from .keylifecycle import KeyInventoryRejected, KeyLifecycleService
from .keylifecycle import parse_inventory as parse_key_inventory
from .report import build_report
from .service import ScanService
from .storage import EvidenceStore
from .telemetry import TelemetryRejected, TelemetryScanService

MAX_FILES = 300
GATE_ORDER = {"PASS": 0, "CONDITIONAL": 1, "FAIL": 2}
TIME_TOLERANCE_S = 600  # clocks of the capture host and the log source may drift a little
PART_LABELS = {"capture": "PCAP", "log": "Log/telemetry", "inventory": "SBOM/lockfile",
               "config": "Cấu hình", "keys": "Inventory khóa", "source": "Mã nguồn",
               "telemetry": "Telemetry khóa/nonce"}
# read by the release assessment, never by an analyser
ASSESSMENT_FILES = {"target.yaml": "target", "target.yml": "target", "target.json": "target",
                    "baseline.yaml": "baseline", "baseline.yml": "baseline"}
IGNORED_SUFFIXES = (".md", ".rst", ".html", ".css", ".js", ".ts", ".png", ".jpg", ".svg", ".sh",
                    ".ps1", ".toml", ".gitignore", ".pyc", ".class", ".jar")
LOCKFILE_NAMES = ("poetry.lock", "pipfile.lock", "package-lock.json", "go.mod", "pom.xml")


class BundleRejected(UploadRejected):
    pass


@dataclass
class BundleResult:
    bundle_id: str
    parts: dict[str, dict[str, Any]] = field(default_factory=dict)
    routing: dict[str, str] = field(default_factory=dict)
    runs: dict[str, Any] = field(default_factory=dict)
    runs_assignment: dict[str, Any] = field(default_factory=dict)
    gate: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def _expand(items: list[tuple[str, bytes]], max_bytes: int) -> list[tuple[str, bytes]]:
    files: list[tuple[str, bytes]] = []
    total = 0
    for name, data in items:
        if not name.lower().endswith(".zip"):
            total += len(data)
            files.append((_safe_path(name), data))
            continue
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile as exc:
            raise BundleRejected("ZIP không hợp lệ") from exc
        with archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                path = _safe_path(info.filename)
                mode = info.external_attr >> 16
                if mode and stat.S_ISLNK(mode):
                    raise BundleRejected("ZIP chứa symlink")
                if path.lower().endswith(".zip"):
                    raise BundleRejected("Không cho phép archive lồng")
                if info.compress_size and info.file_size / info.compress_size > 200:
                    raise BundleRejected("Tỷ lệ nén bất thường")
                total += info.file_size
                if total > max_bytes:
                    raise BundleRejected("Dung lượng sau giải nén vượt giới hạn")
                files.append((path, archive.read(info)))
        if len(files) > MAX_FILES:
            raise BundleRejected(f"Bundle vượt {MAX_FILES} tệp")
    if len(files) > MAX_FILES:
        raise BundleRejected(f"Bundle vượt {MAX_FILES} tệp")
    return files


def route(path: str, data: bytes) -> str:
    """Name the analyser for a file (by name, then by content); ``ignored`` has none."""
    base = path.rsplit("/", 1)[-1].lower()
    if base in ASSESSMENT_FILES:
        return ASSESSMENT_FILES[base]
    if base.endswith(SOURCE_SUFFIXES):
        return "source"
    if base.endswith(IGNORED_SUFFIXES) or base in ("license", "dockerfile"):
        return "ignored"
    if base.endswith(".xml") and b"<testsuite" in data[:2000]:
        return "tests"  # JUnit results of the team's own crypto tests
    if base.endswith(".jsonl") and (b'"value_fingerprint"' in data[:4096]
                                    or b'"nonce_fingerprint"' in data[:4096]):
        return "telemetry"
    if base == RUNS_MANIFEST:
        return "manifest"
    if classify_capture(path) is not None:
        return "capture"
    if base in LOCKFILE_NAMES or (base.startswith("requirements") and base.endswith(".txt")):
        return "inventory"
    if base.endswith((".json", ".yaml", ".yml")):
        try:
            if parse_key_inventory(path, data):
                return "keys"
        except KeyInventoryRejected:
            return "keys"  # let the key analyser reject it with its own message
    if base.endswith(".json"):
        try:
            parse_inventory(path, data)
        except (InventoryError, ValueError):
            return "log"  # CloudTrail / Key Vault / GCP audit / Sysmon JSON
        return "inventory"
    if b"\x00" not in data[:4096] and scan_text(path, data.decode("utf-8", "replace"))[1]:
        return "config"  # sshd_config / nginx / apache / openssl.cnf directives recognised
    return "log"


def merge_runs(capture: dict[str, Any] | None, hunt: dict[str, Any] | None) -> dict[str, Any]:
    """Join the per-part run tables by run id; a run seen by one part only is flagged."""
    table: dict[str, dict[str, Any]] = {}
    for label, runs, unit in (("capture", capture, "packets"), ("log", hunt, "events")):
        for run_id, info in ((runs or {}).get("runs") or {}).items():
            table.setdefault(run_id, {})[label] = {
                "files": info.get("files", []), unit: info.get(unit, 0),
                "finding_ids": info.get("finding_ids", []),
                "time_range": info.get("time_range")}
    parts = [p for p in (capture, hunt) if p]
    unassigned = sorted({f for p in parts for f in p.get("unassigned_files", [])})
    only_one = sorted(r for r, sides in table.items() if parts and len(sides) < len(parts))
    mismatched: list[str] = []
    gaps: dict[str, float] = {}
    for run_id, sides in sorted(table.items()):
        cap = (sides.get("capture") or {}).get("time_range")
        log = (sides.get("log") or {}).get("time_range")
        if cap and log:
            gap = max(cap[0] - log[1], log[0] - cap[1], 0.0)
            gaps[run_id] = round(gap, 1)
            if gap > TIME_TOLERANCE_S:
                mismatched.append(run_id)
    status = ("unknown" if not table else
              "partial" if unassigned else "identified")
    return {
        "run_count": len(table),
        "run_count_status": status,
        "runs": dict(sorted(table.items())),
        "unassigned_files": unassigned,
        "runs_missing_a_source": only_one if len(parts) > 1 else [],
        "runs_time_mismatch": mismatched,
        "time_gap_seconds": gaps,
        "time_tolerance_seconds": TIME_TOLERANCE_S,
        "note": ("Hai nguồn được ghép theo mã lần chạy (runs.json, thư mục hoặc tên run-N). Một lần "
                 "chạy chỉ có PCAP hoặc chỉ có log được đánh dấu, không suy ra nguồn còn thiếu."),
    }


class BundleService:
    def __init__(self, settings: Settings, store: EvidenceStore,
                 captures: CaptureScanService | None = None,
                 deps: DependencyScanService | None = None) -> None:
        self.settings = settings
        self.store = store
        self.captures = captures or CaptureScanService(settings, store)
        self.deps = deps

    def _scan_source(self, group: list[tuple[str, bytes]]):
        if len(group) > self.settings.max_python_files:
            raise BundleRejected("Số tệp nguồn vượt giới hạn")
        if sum(len(data) for _, data in group) > self.settings.max_unpacked_bytes:
            raise BundleRejected("Dung lượng mã nguồn vượt giới hạn")
        return ScanService(self.settings, self.store).scan_sources(
            [SourceFile(path, _decode(data)) for path, data in group])

    def scan_uploads(self, items: list[tuple[str, bytes]],
                     baseline_data: bytes | None = None) -> BundleResult:
        if not items:
            raise BundleRejected("Cần ít nhất một tệp")
        return self.scan_files(self.expand(items), baseline_data)

    def expand(self, items: list[tuple[str, bytes]]) -> list[tuple[str, bytes]]:
        return _expand(items, self.settings.max_capture_bytes + 70 * 1024 * 1024)

    def scan_files(self, files: list[tuple[str, bytes]],
                   baseline_data: bytes | None = None) -> BundleResult:
        result = BundleResult(bundle_id=f"BD-{uuid4().hex[:12]}")
        groups: dict[str, list[tuple[str, bytes]]] = {"capture": [], "inventory": [], "log": [],
                                                     "config": [], "keys": [], "source": [],
                                                     "telemetry": []}
        manifest: tuple[str, bytes] | None = None
        for path, data in files:
            kind = route(path, data)
            result.routing[path] = kind
            if kind == "manifest":
                manifest = (path, data)
            elif kind == "baseline":
                baseline_data = baseline_data or data
            elif kind in groups:
                groups[kind].append((path, data))
        if not any(groups.values()):
            raise BundleRejected("Bundle không có mã nguồn, PCAP, telemetry, log, SBOM/lockfile, "
                                 "cấu hình hay inventory khóa nào")
        self._shared_runs(result, groups, manifest)

        runners = {
            "capture": lambda g: self.captures.scan_uploads(g),
            "log": lambda g: HuntScanService(self.store).scan_uploads(g, baseline_data),
            "inventory": lambda g: (self.deps or DependencyScanService(
                self.settings, self.store)).scan_uploads(g),
            "config": lambda g: ConfigScanService(self.settings, self.store).scan_uploads(g),
            "source": self._scan_source,
            "telemetry": lambda g: TelemetryScanService(self.store).scan_files(g),
            "keys": lambda g: KeyLifecycleService(self.settings, self.store).scan_uploads(g),
        }
        run_tables: dict[str, dict[str, Any] | None] = {"capture": None, "log": None}
        for kind, group in groups.items():
            if not group:
                continue
            try:
                scan = runners[kind](group)
            except (UploadRejected, TelemetryRejected) as exc:
                result.parts[kind] = {"error": str(exc)[:300],
                                      "files": [p for p, _ in group if p != RUNS_MANIFEST]}
                continue
            report = build_report(self.store, scan.summary.scan_id, self.settings)
            result.parts[kind] = {
                "scan_id": scan.summary.scan_id,
                "status": scan.summary.status,
                "file_count": scan.summary.file_count,
                "finding_count": scan.summary.finding_count,
                "gate": report["release_gate"]["decision"],
                "gate_reasons": report["release_gate"]["reasons"],
            }
            if kind == "capture":
                run_tables["capture"] = scan.stats.runs
            elif kind == "log":
                run_tables["log"] = scan.info.get("runs")
            elif kind == "inventory":
                result.parts[kind]["coverage"] = scan.info.get("coverage")
            elif kind == "telemetry":
                meta = self.store.get_scan_metadata(scan.summary.scan_id)
                result.parts[kind] |= {k: meta.get(k) for k in ("nonce_events",
                                                                "restart_or_worker_seen")}
        result.runs = merge_runs(run_tables["capture"], run_tables["log"])
        result.runs["methods"] = result.runs_assignment.get("methods", [])
        result.gate = self._gate(result)
        self.store.save_bundle(result.bundle_id, result.as_dict())
        return result

    @staticmethod
    def _shared_runs(result: BundleResult, groups: dict[str, list[tuple[str, bytes]]],
                     manifest: tuple[str, bytes] | None) -> None:
        """Assign runs once over PCAPs and logs together, then hand each part the same map.

        Assigning per part would let a part whose files all sit in ``run1/`` treat that folder as
        its root and lose the run id; one joint assignment keeps both parts on one vocabulary.
        """
        try:
            user = parse_runs_manifest(manifest[1]) if manifest else None
        except RunManifestError as exc:
            raise BundleRejected(str(exc)) from exc
        paths = [p for kind in ("capture", "log") for p, _ in groups[kind]]
        # The shared root comes from every file of the bundle (SBOM/config at the top included), so
        # a bundle whose PCAPs and logs all sit in run1/ still keeps run1 as the run id.
        everything = [p for group in groups.values() for p, _ in group]
        runs, methods = assign_runs(everything, user)
        runs = {p: runs[p] for p in paths}
        methods = {p: methods[p] for p in paths}
        result.runs_assignment = {"methods": sorted({m for m in methods.values()
                                                     if m != "unassigned"})}
        by_run: dict[str, list[str]] = {}
        for path, run in runs.items():
            if run is not None:
                by_run.setdefault(run, []).append(path)
        if not by_run:
            return
        shared = (RUNS_MANIFEST, json.dumps({"runs": by_run}).encode())
        for kind in ("capture", "log"):
            if groups[kind]:
                groups[kind].append(shared)

    @staticmethod
    def _gate(result: BundleResult) -> dict[str, Any]:
        decisions = [p["gate"] for p in result.parts.values() if "gate" in p]
        reasons = [f"{PART_LABELS[kind]}: {part['gate']}" for kind, part in result.parts.items()
                   if "gate" in part]
        failed = [kind for kind, part in result.parts.items() if "error" in part]
        decision = max(decisions, key=GATE_ORDER.__getitem__) if decisions else "FAIL"
        if failed:
            reasons.append("Phần không phân tích được: "
                           + ", ".join(PART_LABELS[kind] for kind in failed))
            if decision == "PASS":
                decision = "CONDITIONAL"
        if result.runs.get("runs_missing_a_source"):
            reasons.append("Lần chạy chỉ có một nguồn: "
                           + ", ".join(result.runs["runs_missing_a_source"][:20]))
            if decision == "PASS":
                decision = "CONDITIONAL"
        if result.runs.get("runs_time_mismatch"):
            reasons.append("PCAP và log của cùng lần chạy lệch thời gian quá "
                           f"{TIME_TOLERANCE_S // 60} phút, có thể ghép nhầm nguồn: "
                           + ", ".join(result.runs["runs_time_mismatch"][:20]))
            if decision == "PASS":
                decision = "CONDITIONAL"
        return {
            "decision": decision,
            "reasons": reasons,
            "requires_human_signoff": True,
            "note": "Gate gộp là gate xấu nhất của từng phần; mỗi phần có báo cáo và evidence "
                    "chain riêng. AI không tham gia quyết định.",
        }


__all__ = ["BundleRejected", "BundleResult", "BundleService", "merge_runs", "route"]
