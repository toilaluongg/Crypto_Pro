"""One scan over whatever could be collected from a running system.

Nothing is required: a PCAP alone, a log alone or a folder with a mix of both are all valid. Each
file goes to the analyser that owns its kind, each analyser stores its own findings and evidence
chain, and the result joins them and says for every rule whether it was found, not seen, or could
not be checked with these inputs (`coverage.py`).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any
from uuid import uuid4

from . import coverage
from .archives import UploadRejected, expand
from .capture.ingest import classify as classify_capture
from .capture.ingest import is_capture
from .capture.runs import RUNS_MANIFEST, RunManifestError, assign_runs, parse_runs_manifest
from .capture.service import CaptureScanService
from .certificates.service import CertificateScanService, is_pki
from .config import Settings
from .config_scan import ConfigScanService, scan_text
from .deps.inventory import InventoryError, parse_inventory
from .deps.service import DependencyScanService
from .exploitability import ORDER as CLASS_ORDER
from .exploitability import assess
from .hunt.service import HuntScanService
from .keylifecycle import KeyInventoryRejected, KeyLifecycleService
from .keylifecycle import parse_inventory as parse_key_inventory
from .review import NON_BLOCKING, effective_review
from .rules import RULES
from .storage import EvidenceStore
from .telemetry import TelemetryRejected, TelemetryScanService

MAX_FILES = 5000
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
KINDS = {"capture": "PCAP", "log": "Log truy cập khóa", "telemetry": "Telemetry khóa/nonce",
         "certificates": "Chứng chỉ và khóa công khai", "keys": "Kho khóa",
         "config": "Cấu hình TLS/SSH", "inventory": "SBOM/lockfile"}
BASELINE_NAMES = ("baseline.yaml", "baseline.yml")
LOCKFILE_NAMES = ("poetry.lock", "pipfile.lock", "package-lock.json", "go.mod", "pom.xml")
IGNORED_SUFFIXES = (".md", ".rst", ".html", ".css", ".png", ".jpg", ".svg", ".sh", ".ps1", ".toml",
                    ".gitignore", ".pyc", ".class", ".jar", ".py", ".java", ".js", ".ts", ".sol")
TRACE_PATH = Path(__file__).resolve().parent / "resources" / "traceability.json"


class BundleRejected(UploadRejected):
    pass


@lru_cache(maxsize=1)
def load_traceability() -> dict[str, Any]:
    return json.loads(TRACE_PATH.read_text(encoding="utf-8"))


@dataclass
class BundleResult:
    bundle_id: str
    parts: dict[str, dict[str, Any]] = field(default_factory=dict)
    routing: dict[str, str] = field(default_factory=dict)
    observed: list[str] = field(default_factory=list)
    rules: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    next_inputs: list[dict[str, Any]] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    integrity: dict[str, Any] = field(default_factory=dict)
    gate: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def route(path: str, data: bytes) -> str:
    """Name the analyser for a file (by content where possible); ``ignored`` has none."""
    base = path.rsplit("/", 1)[-1].lower()
    if is_capture(data):
        return "capture"
    if base in BASELINE_NAMES:
        return "baseline"
    if is_pki(path, data):
        return "certificates"
    if base == RUNS_MANIFEST:
        return "manifest"
    if base.endswith(IGNORED_SUFFIXES):
        return "ignored"
    if base.endswith(".jsonl") and (b'"value_fingerprint"' in data[:4096]
                                    or b'"nonce_fingerprint"' in data[:4096]):
        return "telemetry"
    if classify_capture(path, data) is not None:
        return "capture"  # TLS key log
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


class BundleService:
    def __init__(self, settings: Settings, store: EvidenceStore,
                 captures: CaptureScanService | None = None,
                 deps: DependencyScanService | None = None) -> None:
        self.settings = settings
        self.store = store
        self.captures = captures or CaptureScanService(settings, store)
        self.deps = deps

    def scan_uploads(self, items: list[tuple[str, bytes]],
                     baseline_data: bytes | None = None) -> BundleResult:
        if not items:
            raise BundleRejected("Cần ít nhất một tệp")
        try:
            files = expand(items, max_bytes=self.settings.max_capture_bytes + 70 * 1024 * 1024,
                           max_files=MAX_FILES)
        except UploadRejected as exc:
            raise BundleRejected(str(exc)) from exc
        return self.scan_files(files, baseline_data)

    def scan_files(self, files: list[tuple[str, bytes]],
                   baseline_data: bytes | None = None) -> BundleResult:
        result = BundleResult(bundle_id=f"BD-{uuid4().hex[:12]}")
        groups: dict[str, list[tuple[str, bytes]]] = {kind: [] for kind in KINDS}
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
            raise BundleRejected("Không có PCAP, log, telemetry, chứng chỉ, kho khóa, cấu hình hay "
                                 "SBOM nào để phân tích")
        self._shared_runs(groups, manifest)
        runners = {
            "capture": lambda g: self.captures.scan_uploads(g),
            "log": lambda g: HuntScanService(self.store).scan_uploads(g, baseline_data),
            "telemetry": lambda g: TelemetryScanService(self.store).scan_files(g),
            "certificates": lambda g: CertificateScanService(self.settings,
                                                             self.store).scan_uploads(g),
            "keys": lambda g: KeyLifecycleService(self.settings, self.store).scan_uploads(g),
            "config": lambda g: ConfigScanService(self.settings, self.store).scan_uploads(g),
            "inventory": lambda g: (self.deps or DependencyScanService(
                self.settings, self.store)).scan_uploads(g),
        }
        metadata: dict[str, dict[str, Any]] = {}
        for kind, group in groups.items():
            if not group:
                continue
            names = [p for p, _ in group if p != RUNS_MANIFEST]
            try:
                scan = runners[kind](group)
            except (UploadRejected, TelemetryRejected) as exc:
                result.parts[kind] = {"error": str(exc)[:300], "files": names}
                result.limitations.append(f"{KINDS[kind]} không đọc được: {str(exc)[:300]}")
                continue
            metadata[kind] = self.store.get_scan_metadata(scan.summary.scan_id)
            result.parts[kind] = {"scan_id": scan.summary.scan_id, "status": scan.summary.status,
                                  "files": names, "finding_count": scan.summary.finding_count}
            result.findings += self._findings(kind, scan.summary.scan_id)
        seen = coverage.observed(metadata)
        result.observed = sorted(seen)
        result.findings.sort(key=lambda f: (CLASS_ORDER[f["exploitability"]["class"]],
                                            SEVERITY_ORDER.get(f["severity"], 9), f["rule_id"],
                                            f["location"]["path"]))
        result.rules = coverage.table(seen, result.findings)
        result.next_inputs = coverage.next_inputs(result.rules)
        result.limitations += _limitations(metadata)
        result.integrity = self.store.verify_evidence_integrity()
        result.gate = gate(result)
        self.store.save_bundle(result.bundle_id, result.as_dict())
        return result

    def _findings(self, kind: str, scan_id: str) -> list[dict[str, Any]]:
        stored = self.store.get_scan(scan_id)
        assert stored is not None
        rows = []
        for finding in stored[1]:
            evidence = self.store.evidence_for_finding(finding.finding_id)
            review = effective_review(evidence)
            rule = RULES[finding.rule_id]
            rows.append({
                "finding_id": finding.finding_id, "rule_id": finding.rule_id, "source": kind,
                "title": rule.title_vi, "cwe_id": finding.cwe_id,
                "attack": coverage.ATTACK.get(finding.rule_id),
                "severity": str(finding.severity), "status": str(finding.status),
                "location": finding.location.model_dump(),
                "reason_codes": finding.evidence.get("reason_codes", []),
                "occurrence_count": finding.evidence.get("occurrence_count", 1),
                "component": finding.evidence.get("component"),
                "cves": sorted({c for v in finding.evidence.get("vulnerabilities") or []
                                for c in v.get("cves") or [v["id"]]}),
                "evidence_ids": [e.evidence_id for e in evidence],
                "review": review,
                "exploitability": assess(finding.rule_id, finding.evidence,
                                         review=(review or {}).get("decision")),
                "recommendation": finding.recommendation,
            })
        return rows

    @staticmethod
    def _shared_runs(groups: dict[str, list[tuple[str, bytes]]],
                     manifest: tuple[str, bytes] | None) -> None:
        """Assign runs once over PCAPs and logs together, then hand each part the same map.

        Assigning per part would let a part whose files all sit in ``run1/`` treat that folder as
        its root and lose the run id; one joint assignment keeps both parts on one vocabulary.
        """
        try:
            user = parse_runs_manifest(manifest[1]) if manifest else None
        except RunManifestError as exc:
            raise BundleRejected(str(exc)) from exc
        # The shared root comes from every file handed in, so that PCAPs and logs that all sit in
        # run1/ still keep run1 as the run id.
        runs, _ = assign_runs([p for group in groups.values() for p, _ in group], user)
        by_run: dict[str, list[str]] = {}
        for kind in ("capture", "log"):
            for path, _data in groups[kind]:
                if runs.get(path) is not None:
                    by_run.setdefault(runs[path], []).append(path)
        if by_run:
            shared = (RUNS_MANIFEST, json.dumps({"runs": by_run}).encode())
            for kind in ("capture", "log"):
                if groups[kind]:
                    groups[kind].append(shared)


def _limitations(metadata: dict[str, dict[str, Any]]) -> list[str]:
    items: list[str] = []
    capture = (metadata.get("capture") or {}).get("stats") or {}
    if capture.get("tls_not_decrypted"):
        items.append(f"{capture['tls_not_decrypted']} phiên TLS không giải mã được (không có key "
                     "log): không thấy nội dung, và với TLS 1.3 không thấy cả chứng chỉ.")
    if capture.get("stream_gaps"):
        items.append(f"PCAP thiếu {capture['stream_gaps']} đoạn dữ liệu TCP: kết quả có thể sót.")
    items += [f"PCAP: {w}" for w in (capture.get("warnings") or [])[:10]]
    if "config" in metadata:
        items.append("Tệp cấu hình chỉ cho biết điều được phép; PCAP mới cho biết phiên thật dùng gì.")
    if "certificates" in metadata:
        items.append("Tệp chứng chỉ chưa chứng minh máy chủ đang dùng đúng chứng chỉ đó.")
    if "keys" in metadata:
        items.append("Kho khóa là metadata đã xuất; không chứng minh khóa còn được dùng hay đã lộ.")
    hunt = (metadata.get("log") or {}).get("hunt") or {}
    if hunt:
        items.append("Phát hiện từ log là giả thuyết cần người điều tra, không phải bằng chứng xâm "
                     "nhập.")
        if (hunt.get("baseline") or {}).get("source") == "learned":
            items.append("Không có baseline.yaml: hành vi bình thường được học từ nửa đầu của "
                         "chính log, nên kẻ có mặt từ đầu sẽ được coi là bình thường.")
        items += [f"Không đọc được: {e}" for e in (hunt.get("parse_errors") or [])[:10]]
    deps = (metadata.get("inventory") or {}).get("dependencies") or {}
    if deps:
        items.append("Chỉ đối chiếu tên và phiên bản thư viện mật mã với advisory; chưa chứng minh "
                     "hàm bị lỗi được gọi tới.")
        cov = deps.get("coverage") or {}
        if cov and cov.get("status") != "complete":
            items.append(f"Mới tra được {cov.get('checked', 0)}/{cov.get('declared', 0)} thư viện; "
                         "phần còn lại chưa được xác minh.")
    return items


def gate(result: BundleResult) -> dict[str, Any]:
    """Advisory only. PASS needs every rule checked and nothing open."""
    open_items = [f for f in result.findings
                  if (f["review"] or {}).get("decision") not in NON_BLOCKING]
    proven = [f for f in open_items if f["severity"] in ("critical", "high")
              and f["exploitability"]["class"] == "exploitable"
              and (f["status"] == "dynamic_confirmed"
                   or (f["review"] or {}).get("decision") == "confirmed")]
    unchecked = [r["group"] for r in result.rules if r["verdict"] in (coverage.BLIND,
                                                                      coverage.PARTLY)]
    reasons = []
    if not result.integrity.get("valid"):
        reasons.append("Chuỗi bằng chứng không hợp lệ.")
    if proven:
        reasons.append(f"{len(proven)} lỗi high/critical khai thác được, đã thấy lúc chạy hoặc đã "
                       "được người duyệt xác nhận.")
    decision = "FAIL" if reasons else "PASS"
    if open_items and decision == "PASS":
        decision = "CONDITIONAL"
        reasons.append(f"{len(open_items)} phát hiện còn mở cần người duyệt.")
    if unchecked:
        if decision == "PASS":
            decision = "CONDITIONAL"
        reasons.append("Chưa kiểm được hết: " + ", ".join(unchecked) + ".")
    if "error" in json.dumps([list(p) for p in result.parts.values()]) and decision == "PASS":
        decision = "CONDITIONAL"
    return {"decision": decision, "reasons": reasons or ["Mọi luật đã kiểm và không thấy gì."],
            "requires_human_signoff": True}


__all__ = ["KINDS", "BundleRejected", "BundleResult", "BundleService", "gate",
           "load_traceability", "route"]
