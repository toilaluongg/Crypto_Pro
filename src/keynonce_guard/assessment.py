"""Release assessment: the ten-step agent workflow of Topic 03 (§9 architecture, §17 workflow).

Input:  one evidence package of one build. ``target.yaml`` says what is assessed and who allowed
        it; the other files are source, PCAP, telemetry, audit logs, SBOM, configuration, key
        inventory and JUnit results of the team's own crypto tests.
Output: a verdict per security requirement SR-01..SR-08, the issues with evidence and retest
        instructions, what is still missing, and a PASS / CONDITIONAL / FAIL gate for a human.

The planner is a fixed table, not a model: each requirement lists the checks it needs and the
input each check needs. Everything after the scans is recomputed from the store on every read, so
a human review changes the verdict without a new scan. No step asks an AI provider anything.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any
from uuid import uuid4
from xml.etree import ElementTree as ET  # DOCTYPE/ENTITY rejected before parsing

import yaml

from .bundle import PART_LABELS, BundleRejected, BundleService, route
from .config import Settings
from .deps.inventory import InventoryError
from .deps.inventory import parse_inventory as parse_sbom
from .exploitability import ORDER as CLASS_ORDER
from .ingest import INSTALLED, JS_SUFFIXES, UploadRejected
from .keylifecycle import KeyInventoryRejected
from .keylifecycle import parse_inventory as parse_keys
from .models import EvidenceRecord
from .report import STANDING_LIMITATIONS, build_report, load_traceability
from .review import NON_BLOCKING, compare_scans
from .rules import RULES
from .storage import EvidenceStore

VERSION = "1.0.0"
SIGNOFF_TOOL = "human-release-gate"
ENVIRONMENTS = ("lab", "staging", "pre-production")
NONCE_RULES = frozenset({"KN003", "KN004", "KN007", "KN008", "KN026", "KN036"})
HUNT_RULES = frozenset({"KN021", "KN022", "KN023", "KN024", "KN025"})


class AssessmentRejected(UploadRejected):
    pass


# ------------------------------------------------------------------ step 3: the requirement plan
@dataclass(frozen=True)
class Control:
    control_id: str
    sr: str
    title: str
    needs: tuple[str, ...]  # any of these inputs lets the check run
    rules: frozenset[str]   # an open finding of these rules, from ``sources``, fails the check
    sources: tuple[str, ...]
    provide: str            # what to hand in when the input is missing


def _c(control_id: str, sr: str, title: str, needs: tuple[str, ...], rules: set[str] | frozenset,
       provide: str, sources: tuple[str, ...] | None = None) -> Control:
    return Control(control_id, sr, title, needs, frozenset(rules), sources or needs, provide)


CONTROLS: tuple[Control, ...] = (
    _c("C01", "SR-01", "Khóa, salt và token trong mã nguồn đến từ nguồn an toàn", ("source",),
       {"KN001", "KN002", "KN009", "KN033"}, "Thư mục mã nguồn .py, .java, .js, .ts của bản build"),
    _c("C02", "SR-01", "Bộ sinh ngẫu nhiên lúc chạy đúng nguồn gốc và không lặp", ("telemetry",),
       {"KN001", "KN002", "KN027", "KN028", "KN030", "KN055"},
       "Telemetry JSONL theo schema khóa/nonce (USER_GUIDE, mục Telemetry)"),
    _c("C03", "SR-02", "Mỗi khóa có chủ, mục đích, hạn dùng và lịch đổi khóa", ("keys",),
       {"KN006"}, "Bản export KMS hoặc inventory.yaml của các khóa dịch vụ dùng"),
    _c("C04", "SR-02", "Khóa chỉ được dùng trong hạn và không lộ trên đường truyền",
       ("telemetry",), {"KN006", "KN009", "KN029", "KN037"},
       "Telemetry có key_id_hash, lifecycle_state và expires_at", ("telemetry", "capture")),
    _c("C05", "SR-03", "Mã nguồn không dùng nonce cố định hoặc sai cách", ("source",),
       NONCE_RULES, "Thư mục mã nguồn .py, .java, .js, .ts của bản build"),
    _c("C06", "SR-03", "Nonce không lặp qua khởi động lại hoặc nhiều tiến trình",
       ("capture", "telemetry"), NONCE_RULES | {"KN002"},
       "PCAP kèm TLS key log của ít nhất hai lần chạy (run1/, run2/), hoặc telemetry có hai boot_id",
       ("capture", "telemetry")),
    _c("C07", "SR-04", "Mã nguồn không dùng sai thuật toán, tham số hoặc bước xác thực",
       ("source",), {"KN005", "KN006", "KN012", "KN013", "KN014", "KN031", "KN032", "KN034", "KN035",
                     "KN040", "KN041", "KN042", "KN043", "KN044", "KN054"},
       "Thư mục mã nguồn .py, .java, .js, .ts của bản build"),
    _c("C08", "SR-04", "Kênh truyền và cấu hình thực tế đủ mạnh", ("capture", "config"),
       {"KN001", "KN005", "KN010", "KN011", "KN012", "KN013", "KN014", "KN015", "KN016", "KN017", "KN038",
        "KN039", "KN052", "KN018", "KN031", "KN032", "KN034", "KN050"},
       "PCAP của phiên thật trên staging và tệp cấu hình TLS/SSH"),
    _c("C09", "SR-04", "Test vector đã biết (KAT) đạt", ("tests",), set(),
       "JUnit XML, khai báo tests.known_answer trong target.yaml"),
    _c("C10", "SR-04", "Bản mã hoặc tag bị sửa thì bị từ chối", ("tests",), set(),
       "JUnit XML, khai báo tests.tamper_rejected trong target.yaml"),
    _c("C11", "SR-03", "Test khởi động lại và chạy song song đạt", ("tests",), set(),
       "JUnit XML, khai báo tests.restart và tests.concurrency trong target.yaml"),
    _c("C12", "SR-05", "Mọi phụ thuộc được đối chiếu đúng phiên bản với CVE", ("inventory",),
       {"KN019", "KN020"}, "SBOM CycloneDX/SPDX hoặc lockfile có ghim phiên bản, và chạy khi có mạng để tra "
       "CVE mới nhất"),
    _c("C13", "SR-06", "Truy cập khóa và secret khớp hành vi bình thường", ("log",), HUNT_RULES,
       "Log KMS/secret (CloudTrail, Key Vault, GCP, auditd, Sysmon) kèm baseline.yaml"),
    _c("C14", "SR-07", "Đợt đánh giá có người cho phép, còn hạn và gắn với đúng bản build",
       ("target",), set(),
       "target.yaml có name, version, commit hoặc image_digest, environment, authorized_by, "
       "expires_at"),
    _c("C16", "SR-04", "Hạ tầng, service mesh và chứng chỉ không mở đường tới khóa và dữ liệu",
       ("posture",), {"KN045", "KN046", "KN047", "KN048", "KN049", "KN050", "KN051", "KN053"},
       "Tệp Terraform (.tf), manifest Kubernetes/Istio (.yaml) và chứng chỉ, CSR, CRL, khóa công "
       "khai (.pem, .crt, .csr, .crl, .pub) của bản triển khai"),
    _c("C15", "SR-08", "Phát hiện nghiêm trọng đã được duyệt hoặc quét lại", (), set(), ""),
)
TEST_CONTROLS = {"C09": ("known_answer",), "C10": ("tamper_rejected",),
                 "C11": ("restart", "concurrency")}
# Status of a check, worst first. ``failed`` blocks; the next four need a person or more input.
CHECK_ORDER = ("failed", "review", "missing_input", "partial", "passed", "not_applicable")
SR_VERDICT = {"failed": "violated", "review": "needs_review", "missing_input": "not_assessed",
              "partial": "partly_assessed", "passed": "supported",
              "not_applicable": "not_applicable"}

FAMILIES: dict[str, tuple[str, frozenset[str]]] = {
    "nonce": ("Nonce cố định, lặp hoặc bị đặt lại", NONCE_RULES),
    "randomness": ("Giá trị bí mật sinh từ nguồn yếu", frozenset(
        {"KN002", "KN027", "KN028", "KN030"})),
    "key_exposure": ("Khóa bị lộ hoặc nằm cố định",
                     frozenset({"KN001", "KN009", "KN037", "KN055"})),
    "key_lifecycle": ("Khóa sai vòng đời", frozenset({"KN006", "KN029"})),
    "authentication": ("Bỏ qua bước xác thực dữ liệu", frozenset(
        {"KN005", "KN014", "KN017", "KN035"})),
    "algorithm": ("Thuật toán hoặc tham số yếu", frozenset(
        {"KN013", "KN031", "KN032", "KN033", "KN034"})),
    "channel": ("Kênh truyền yếu hoặc lộ thông tin đăng nhập", frozenset(
        {"KN010", "KN011", "KN012", "KN015", "KN016", "KN018", "KN038", "KN039", "KN052"})),
    "dependency": ("Phụ thuộc có lỗ hổng đã công bố", frozenset({"KN019", "KN020"})),
    "access": ("Truy cập khóa hoặc secret bất thường", HUNT_RULES),
    "infrastructure": ("Hạ tầng mở đường tới khóa, secret hoặc dữ liệu", frozenset(
        {"KN045", "KN046", "KN047", "KN048", "KN049", "KN053"})),
    "pki": ("Chứng chỉ hoặc khóa công khai hỏng", frozenset({"KN050", "KN051"})),
    "misuse": ("Bước bảo vệ của giao thức bị tắt hoặc tự chế", frozenset(
        {"KN040", "KN041", "KN042", "KN043", "KN044", "KN054"})),
}
CRYPTO_IMPORTS = {"cryptography": "cryptography", "Crypto": "pycryptodome",
                  "Cryptodome": "pycryptodomex", "nacl": "pynacl", "jwt": "pyjwt",
                  "jose": "python-jose", "jwcrypto": "jwcrypto", "authlib": "authlib",
                  "paramiko": "paramiko", "rsa": "rsa", "ecdsa": "ecdsa", "OpenSSL": "pyopenssl"}
NPM_CRYPTO = re.compile(
    r"(?:from\s*|require\(\s*|import\s*\(?\s*)['\"](crypto-js|jsonwebtoken|jose|node-forge|tweetnacl|"
    r"aes-js|jwt-simple|libsodium-wrappers|express-jwt|passport-jwt|@fastify/jwt)(?=['\"/])")
RETIRED = {"revoked", "revoked_enabled", "destroyed", "pending_deletion", "disabled"}


# ------------------------------------------------------------------ step 1: scope
def parse_target(data: bytes, now: datetime | None = None) -> dict[str, Any]:
    """Validate target.yaml. An invalid or expired authorization stops the run (deny by default)."""
    if len(data) > 64 * 1024:
        raise AssessmentRejected("target.yaml vượt 64 KiB")
    try:
        doc = yaml.safe_load(data.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise AssessmentRejected("target.yaml không đọc được") from exc
    if not isinstance(doc, dict):
        raise AssessmentRejected("target.yaml phải là một bảng khóa/giá trị")
    known = {"name", "version", "commit", "image_digest", "environment", "authorized_by",
             "expires_at", "tests", "not_applicable"}
    if set(doc) - known:
        raise AssessmentRejected("target.yaml có trường lạ: "
                                 + ", ".join(sorted(map(str, set(doc) - known)))[:200])
    out: dict[str, Any] = {}
    for name in ("name", "version", "environment", "authorized_by"):
        value = str(doc.get(name) or "").strip()
        if not value or len(value) > 200:
            raise AssessmentRejected(f"target.yaml thiếu hoặc sai trường {name}")
        out[name] = value
    if out["environment"] not in ENVIRONMENTS:
        raise AssessmentRejected("environment phải là " + ", ".join(ENVIRONMENTS)
                                 + ": công cụ đánh giá trước production")
    expires = doc.get("expires_at")
    if isinstance(expires, str):
        try:
            expires = datetime.fromisoformat(expires)
        except ValueError as exc:
            raise AssessmentRejected("expires_at phải theo ISO 8601") from exc
    if isinstance(expires, date) and not isinstance(expires, datetime):
        expires = datetime(expires.year, expires.month, expires.day, 23, 59, 59, tzinfo=UTC)
    if not isinstance(expires, datetime):
        raise AssessmentRejected("target.yaml thiếu expires_at")
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=UTC)
    if expires <= (now or datetime.now(UTC)):
        raise AssessmentRejected("Giấy phép đánh giá đã hết hạn")
    out["expires_at"] = expires.isoformat()
    for name, pattern in (("commit", r"[0-9a-f]{7,64}"), ("image_digest", r"sha256:[0-9a-f]{64}")):
        value = str(doc.get(name) or "").strip().lower()
        if value and not re.fullmatch(pattern, value):
            raise AssessmentRejected(f"{name} không đúng dạng")
        out[name] = value or None
    out["tests"] = _tests_map(doc.get("tests") or {})
    out["not_applicable"] = _exceptions(doc.get("not_applicable") or {})
    return out


def _tests_map(raw: Any) -> dict[str, list[str]]:
    allowed = {name for names in TEST_CONTROLS.values() for name in names}
    if not isinstance(raw, dict) or set(raw) - allowed:
        raise AssessmentRejected("tests chỉ nhận: " + ", ".join(sorted(allowed)))
    return {k: [str(x)[:200] for x in (v if isinstance(v, list) else [v])][:50]
            for k, v in raw.items()}


def _exceptions(raw: Any) -> dict[str, str]:
    # C14 and C15 guard the process itself, so nobody can declare them away.
    allowed = {c.control_id for c in CONTROLS} - {"C14", "C15"}
    if not isinstance(raw, dict) or set(raw) - allowed:
        raise AssessmentRejected("not_applicable chỉ nhận mã kiểm tra C01–C13")
    if any(len(str(v or "").strip()) < 10 for v in raw.values()):
        raise AssessmentRejected("not_applicable cần lý do cụ thể cho từng mã")
    return {k: str(v).strip()[:300] for k, v in raw.items()}


def parse_junit(data: bytes) -> dict[str, str]:
    """Test name -> passed | failed | skipped. Only names and outcomes are kept."""
    text = data.decode("utf-8", "replace")
    if len(data) > 10 * 1024 * 1024 or re.search(r"<!DOCTYPE|<!ENTITY", text, re.IGNORECASE):
        raise AssessmentRejected("JUnit XML không hợp lệ hoặc quá lớn")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise AssessmentRejected("JUnit XML không đọc được") from exc
    results: dict[str, str] = {}
    for case in root.iter("testcase"):
        tags = {child.tag for child in case}
        outcome = ("failed" if tags & {"failure", "error"} else
                   "skipped" if "skipped" in tags else "passed")
        name = str(case.get("name"))[:200]
        # a parametrised or repeated test counts with its worst outcome
        order = ("passed", "skipped", "failed")
        results[name] = max(results.get(name, "passed"), outcome, key=order.index)
    return results


# ------------------------------------------------------------------ step 2: inventory facts
def collect_facts(files: list[tuple[str, bytes]], routing: dict[str, str]) -> dict[str, Any]:
    """Facts that no single analyser owns; needed to compare one source with another."""
    imports: set[str] = set()
    components: set[str] = set()
    retired: dict[str, str] = {}
    used: set[str] = set()
    tests: dict[str, str] = {}
    errors: list[str] = []
    for path, data in files:
        kind = routing.get(path)
        if kind == "source" and path.lower().endswith(".py"):
            try:
                tree = ast.parse(data.decode("utf-8", "replace"))
            except (SyntaxError, ValueError, RecursionError):
                continue
            for node in ast.walk(tree):
                names = ([a.name for a in node.names] if isinstance(node, ast.Import) else
                         [node.module or ""] if isinstance(node, ast.ImportFrom)
                         and not node.level else [])
                imports |= {CRYPTO_IMPORTS[n.split(".")[0]] for n in names
                            if n.split(".")[0] in CRYPTO_IMPORTS}
        elif kind == "source" and path.lower().endswith(JS_SUFFIXES) and not INSTALLED.search(path):
            imports |= set(NPM_CRYPTO.findall(data.decode("utf-8", "replace")))
        elif kind == "inventory":
            try:
                components |= {c.name.lower().replace("_", "-")
                               for c in parse_sbom(path, data)[0]}
            except (InventoryError, ValueError):
                continue
        elif kind == "keys":
            try:
                retired |= {r.key_id: r.state for r in parse_keys(path, data)
                            if r.state in RETIRED}
            except KeyInventoryRejected:
                continue
        elif kind == "telemetry":
            for line in data.decode("utf-8", "replace").splitlines():
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if isinstance(event, dict) and event.get("operation") in ("encrypt", "sign") \
                        and event.get("key_id_hash"):
                    used.add(str(event["key_id_hash"]))
        elif kind == "tests":
            try:
                for name, outcome in parse_junit(data).items():
                    tests[name] = outcome if tests.get(name) != "failed" else "failed"
            except AssessmentRejected as exc:
                errors.append(f"{path}: {exc}")
    return {"crypto_imports": sorted(imports), "component_names": sorted(components),
            "retired_keys": retired, "keys_used": sorted(used)[:5000], "tests": tests,
            "errors": errors[:20]}


# ------------------------------------------------------------------ service
class AssessmentService:
    def __init__(self, settings: Settings, store: EvidenceStore,
                 bundles: BundleService | None = None) -> None:
        self.settings = settings
        self.store = store
        self.bundles = bundles or BundleService(settings, store)

    # steps 1-7: run the analysers
    def run(self, items: list[tuple[str, bytes]], baseline_id: str | None = None,
            now: datetime | None = None) -> dict[str, Any]:
        assessment_id = f"AS-{uuid4().hex[:12]}"
        files = self.bundles.expand(items)
        routing = {path: route(path, data) for path, data in files}
        targets = [data for path, data in files if routing[path] == "target"]
        try:
            if len(targets) > 1:
                raise AssessmentRejected("Chỉ được có một target.yaml")
            target = parse_target(targets[0], now) if targets else None
            previous = self._baseline(baseline_id, target)
        except AssessmentRejected as exc:
            self.store.add_audit("assess", assessment_id, "deny", str(exc))
            raise
        self.store.add_audit("assess", (target or {}).get("name", assessment_id), "allow",
                             "scope_valid" if target else "passive_only_no_target", assessment_id)
        result = self.bundles.scan_files(files)
        for kind, part in result.parts.items():
            self.store.add_audit(f"assess:{kind}", part.get("scan_id") or kind,
                                 "error" if "error" in part else "done",
                                 part.get("error") or part["status"], assessment_id)
        payload = {
            "assessment_id": assessment_id, "version": VERSION, "target": target,
            "bundle_id": result.bundle_id, "baseline_id": previous,
            "input_digest": "sha256:" + hashlib.sha256("\n".join(sorted(
                f"{path} {hashlib.sha256(data).hexdigest()}" for path, data in files)
            ).encode()).hexdigest(),
            "routing": routing, "parts": result.parts, "runs": result.runs,
            "facts": collect_facts(files, routing),
        }
        self.store.save_assessment(assessment_id, payload)
        # chained, so a later edit of the stored assessment is visible in the integrity check
        self.store.add_evidence(None, EvidenceRecord(
            run_id=assessment_id, target_digest=payload["input_digest"],
            tool_id="release-assessment", tool_version=VERSION,
            observed={"payload_digest": _digest(payload)}))
        return self.report(assessment_id)

    def _baseline(self, baseline_id: str | None, target: dict[str, Any] | None) -> str | None:
        if not baseline_id:
            return None
        old = self.store.get_assessment(baseline_id)
        if old is None:
            raise AssessmentRejected("Không tìm thấy lần đánh giá gốc")
        if (old.get("target") or {}).get("name") != (target or {}).get("name"):
            raise AssessmentRejected("Lần đánh giá gốc thuộc hệ thống khác")
        return baseline_id

    # steps 8-10: recomputed from the store on every read
    def report(self, assessment_id: str) -> dict[str, Any]:
        payload = self.store.get_assessment(assessment_id)
        if payload is None:
            raise KeyError(assessment_id)
        created = payload.pop("created_at")
        records = self.store.evidence_for_run(assessment_id)
        integrity = self.store.verify_evidence_integrity()
        intact = bool(integrity.get("valid")) and any(
            r.observed.get("payload_digest") == _digest(payload) for r in records)
        reports = {kind: build_report(self.store, part["scan_id"], self.settings)
                   for kind, part in payload["parts"].items() if part.get("scan_id")}
        findings = [{**f, "source": kind, "control": _control_of(kind, f["rule_id"]),
                     "resolved": _resolved(f), "blocking": _blocking(f)}
                    for kind, rep in reports.items() for f in rep["findings"]]
        retest = self._retest(payload)
        controls = _evaluate(payload, reports, findings, retest)
        issues = _fuse(findings)
        conflicts = _contradictions(payload, reports, findings, controls)
        for conflict in conflicts:  # a disputed check cannot count as passed
            row = next(c for c in controls if c["control_id"] == conflict["control_id"])
            if row["status"] in ("passed", "partial"):
                row["status"] = "review"
            row["notes"].append(f"Mâu thuẫn {conflict['id']}")
        status = {c["control_id"]: c for c in controls}
        if status["C06"]["status"] == "failed" and status["C05"]["status"] == "passed":
            # the running service shows the bug, so "no static finding" is a miss, not a pass
            status["C05"]["status"] = "review"
            status["C05"]["notes"].append("Phân tích tĩnh không thấy lỗi, nhưng dữ liệu chạy thật "
                                          "có nonce lặp (C06)")
        requirements = _requirements(controls)
        accepted = [f for f in findings
                    if (f.get("review") or {}).get("decision") == "accepted_risk"]
        gate = _gate(controls, conflicts, accepted, intact)
        signoff = next(({**r.observed, "evidence_id": r.evidence_id} for r in reversed(records)
                        if r.tool_id == SIGNOFF_TOOL), None)
        if signoff and signoff["state_digest"] != _state(gate, controls, issues):
            signoff = {**signoff, "stale": True}  # findings or reviews changed after signing
        body = {
            "assessment_id": assessment_id, "created_at": created, "version": VERSION,
            "target": payload["target"], "input_digest": payload["input_digest"],
            "baseline_id": payload["baseline_id"], "gate": gate, "signoff": signoff,
            "state_digest": _state(gate, controls, issues),
            "requirements": requirements, "controls": controls, "issues": issues,
            "contradictions": conflicts, "retest": retest, "parts": payload["parts"],
            "runs": payload["runs"], "routing": payload["routing"],
            "residual_risks": sorted({f"{PART_LABELS[k]}: {item}" for k, rep in reports.items()
                                      for item in rep["limitations"][:-1]}),
        }
        body["steps"] = _steps(payload, body, findings)
        return body

    def _retest(self, payload: dict[str, Any]) -> dict[str, Any] | None:
        if not payload["baseline_id"]:
            return None
        old = self.store.get_assessment(payload["baseline_id"])
        out: dict[str, Any] = {k: [] for k in ("fixed", "persisting", "new", "not_rechecked")}
        if old is None:
            return {**out, "summary": {k: 0 for k in out}, "error": "Mất dữ liệu lần đánh giá gốc"}
        for kind in sorted(set(old["parts"]) | set(payload["parts"])):
            before = old["parts"].get(kind, {}).get("scan_id")
            after = payload["parts"].get(kind, {}).get("scan_id")
            if before and after:
                diff = compare_scans(self.store, before, after)
                for key in out:
                    out[key] += [{**x, "source": kind} for x in diff[key]]
            elif before:  # the input was dropped: nothing was shown to be fixed
                rep = build_report(self.store, before, self.settings)
                out["not_rechecked"] += [
                    {"finding_id": f["finding_id"], "rule_id": f["rule_id"],
                     "severity": f["severity"], "status": f["status"], "source": kind,
                     "location": f"{f['location']['path']}:{f['location']['line']}"}
                    for f in rep["findings"]]
        for item in out["not_rechecked"]:
            finding = self.store.get_finding(item["finding_id"])
            if finding is not None:
                rep = build_report(self.store, finding.scan_id, self.settings)
                row = next(f for f in rep["findings"] if f["finding_id"] == item["finding_id"])
                item["blocking"] = _blocking(row)
        return {**out, "summary": {k: len(v) for k, v in out.items()}}

    def sign(self, assessment_id: str, decision: str, reviewer: str, reason: str
             ) -> dict[str, Any]:
        """Step 10: a named person accepts or rejects this exact state of the assessment."""
        reviewer, reason = " ".join(reviewer.split())[:120], " ".join(reason.split())[:1000]
        if decision not in ("approve", "reject"):
            raise AssessmentRejected("decision phải là approve hoặc reject")
        if not reviewer or len(reason) < 5:
            raise AssessmentRejected("Cần tên người duyệt và lý do")
        body = self.report(assessment_id)
        if decision == "approve":
            if body["gate"]["decision"] == "FAIL":
                raise AssessmentRejected("Gate FAIL: phải sửa và đánh giá lại trước khi duyệt")
            pending = [c["control_id"] for c in body["controls"]
                       if c["control_id"] == "C15" and c["status"] != "passed"]
            if pending:
                raise AssessmentRejected("Còn phát hiện high/critical chưa được duyệt từng mục")
        self.store.add_evidence(None, EvidenceRecord(
            run_id=assessment_id, target_digest=body["input_digest"], tool_id=SIGNOFF_TOOL,
            tool_version=VERSION, observed={
                "decision": decision, "reviewer": reviewer, "reason": reason,
                "gate": body["gate"]["decision"], "conditions": body["gate"]["to_pass"][:50],
                "state_digest": body["state_digest"], "signed_at": datetime.now(UTC).isoformat()}))
        return self.report(assessment_id)


# ------------------------------------------------------------------ steps 8-10: pure functions
def _digest(payload: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(json.dumps(
        payload, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()


def _state(gate: dict[str, Any], controls: list[dict], issues: list[dict]) -> str:
    return _digest({"gate": gate["decision"], "controls": [[c["control_id"], c["status"]]
                                                            for c in controls],
                    "findings": sorted([f["finding_id"], f["resolved"]]
                                       for i in issues for f in i["findings"])})


def _resolved(f: dict[str, Any]) -> bool:
    return f["status"] == "fixed" or (f.get("review") or {}).get("decision") in NON_BLOCKING


def _blocking(f: dict[str, Any]) -> bool:
    """Open, high or critical, and either seen at run time in a form that can be used or confirmed
    by a person; or a known-exploited CVE."""
    if _resolved(f):
        return False
    confirmed = ((f["status"] == "dynamic_confirmed"
                  and f["exploitability"]["class"] == "exploitable")
                 or (f.get("review") or {}).get("decision") == "confirmed")
    return ("CISA_KEV_KNOWN_EXPLOITED" in f["reason_codes"]
            or (confirmed and f["severity"] in ("high", "critical")))


def _control_of(source: str, rule_id: str) -> str:
    for control in CONTROLS:
        if source in control.sources and rule_id in control.rules:
            return control.control_id
    return "C07" if source == "source" else "C08"


def _coverage_gaps(control: Control, payload: dict[str, Any], reports: dict[str, Any]
                   ) -> list[str]:
    """Why a check that did run does not cover what it claims to cover."""
    gaps: list[str] = []
    present = [k for k in control.needs if k in payload["parts"]]
    for kind in present:
        if "error" in payload["parts"][kind]:
            gaps.append(f"{PART_LABELS[kind]} không phân tích được: "
                        f"{payload['parts'][kind]['error']}")
        elif kind in reports:
            gaps += [x for x in reports[kind]["limitations"]
                     if not x.startswith(STANDING_LIMITATIONS)
                     # runs matter for the restart check only, which looks at them itself
                     and "lần chạy" not in x and "trùng nội dung" not in x]
    if control.control_id == "C06":
        cap = reports["capture"]["scan"].get("stats") or {} if "capture" in reports else {}
        tel = payload["parts"].get("telemetry", {})
        seen = set(cap.get("aead_files") or [])
        runs = ((cap.get("runs") or {}).get("runs") or {}).values()
        by_capture = sum(bool(seen & set(run["files"])) for run in runs) >= 2
        by_telemetry = tel.get("restart_or_worker_seen") and tel.get("nonce_events")
        if not (by_capture or by_telemetry):
            gaps.append("Chưa thấy nonce của ít nhất hai lần chạy, nên chưa kiểm tra được khởi "
                        "động lại")
    if control.control_id == "C04":
        unknown = payload["parts"].get("telemetry", {}).get("events_without_key_lifetime")
        if unknown:
            gaps.append(f"{unknown} sự kiện không nêu lifecycle_state hay expires_at của khóa, nên "
                        "chưa biết khóa có được dùng trong hạn không")
    if control.control_id == "C08":
        if "capture" not in reports:
            gaps.append("Mới có tệp cấu hình, chưa có PCAP để biết phiên thật dùng gì")
        elif "config" not in reports:
            gaps.append("Mới có PCAP, chưa có tệp cấu hình để biết còn cho phép giao thức yếu không")
    return gaps


def _test_check(control: Control, payload: dict[str, Any]) -> tuple[str, list[str]]:
    results = payload["facts"]["tests"]
    wanted = (payload["target"] or {}).get("tests", {})
    notes = list(payload["facts"]["errors"])
    status = "passed"
    for name in TEST_CONTROLS[control.control_id]:
        declared = wanted.get(name, [])
        outcomes = {t: results.get(t) for t in declared}
        failed = [t for t, o in outcomes.items() if o == "failed"]
        absent = [t for t, o in outcomes.items() if o in (None, "skipped")]
        if failed:
            return "failed", [f"Test không đạt: {', '.join(failed)}"]
        if not declared or absent:
            status = "missing_input"
            notes.append(f"Chưa khai báo tests.{name}" if not declared else
                         f"Không có kết quả cho: {', '.join(absent)}")
    return status, notes


def _evaluate(payload: dict[str, Any], reports: dict[str, Any], findings: list[dict],
              retest: dict[str, Any] | None) -> list[dict[str, Any]]:
    target = payload["target"]
    exceptions = (target or {}).get("not_applicable", {})
    rows: list[dict[str, Any]] = []
    for control in CONTROLS:
        cid = control.control_id
        mine = [f for f in findings if f["control"] == cid and not f["resolved"]
                and f["exploitability"]["counts"]]
        notes: list[str] = []
        if any(f["blocking"] for f in mine):
            status = "failed"
        elif mine:
            status = "review"
        elif cid in exceptions:
            status, notes = "not_applicable", [exceptions[cid]]
        elif cid in TEST_CONTROLS:
            status, notes = _test_check(control, payload)
        elif cid == "C14":
            status = "passed" if target else "missing_input"
            if target and not (target["commit"] or target["image_digest"]):
                status, notes = "partial", ["Thiếu commit hoặc image_digest của bản build"]
        elif cid == "C15":
            high = [f for f in findings if not f["resolved"]
                    and f["severity"] in ("high", "critical") and f["exploitability"]["counts"]]
            dropped = [x for x in (retest or {}).get("not_rechecked", []) if x.get("blocking")]
            status = "failed" if dropped else "review" if high else "passed"
            if high:
                notes.append(f"{len(high)} phát hiện high/critical còn mở")
            if dropped:
                notes.append(f"{len(dropped)} phát hiện chặn phát hành của lần trước chưa được "
                             "kiểm tra lại vì thiếu tệp")
        elif cid == "C16" and "posture" not in payload["parts"]:
            # many releases are not deployed from Terraform or Kubernetes; say so, do not block
            status, notes = "not_applicable", [(
                "Gói không có tệp hạ tầng hay chứng chỉ nên chưa kiểm phần này. Nếu bản này triển "
                "khai bằng Terraform, Kubernetes/Istio hoặc dùng chứng chỉ riêng, hãy nộp các tệp đó.")]
        elif not any(kind in payload["parts"] for kind in control.needs):
            status = "missing_input"
        else:
            notes = _coverage_gaps(control, payload, reports)
            status = "partial" if notes else "passed"
        if mine:
            notes = [f"{len(mine)} phát hiện còn mở", *_coverage_gaps(control, payload, reports)]
        rows.append({
            "control_id": cid, "sr": control.sr, "title": control.title, "status": status,
            "inputs": [k for k in control.needs
                       if k in payload["parts"] or k in payload["routing"].values()],
            "needs": list(control.needs), "notes": notes,
            "provide": control.provide if status in ("missing_input", "partial") else None,
            "finding_ids": [f["finding_id"] for f in findings if f["control"] == cid],
            "evidence_ids": sorted({e for f in findings if f["control"] == cid
                                    for e in f["evidence_ids"]}),
        })
    return rows


def _requirements(controls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    trace = load_traceability()
    for row in trace["topic_matrix"]:
        mine = [c for c in controls if c["sr"] == row["sr"]]
        worst = min((c["status"] for c in mine), key=CHECK_ORDER.index)
        rows.append({"sr": row["sr"], "text": trace["requirements"][row["sr"]], "cr": row["cr"],
                     "threat": row["threat"], "verdict": SR_VERDICT[worst],
                     "controls": [c["control_id"] for c in mine]})
    return rows


def _algorithm(f: dict[str, Any]) -> str | None:
    match = re.search(r"GCM|CCM|CBC|CTR|ECB|CHACHA20", json.dumps(f.get("reason_codes")).upper())
    return match.group() if match else None


def _fuse(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One issue per weakness family. Members keep their own evidence; nothing is dropped.

    Confidence comes from the kind of evidence, never from a model: ``observed`` when the input
    shows the event itself, ``corroborated`` when two independent sources show the same weakness,
    ``single_source`` for one static source, ``hypothesis`` when every member needs review.
    Corroboration raises confidence only; it never blocks a release on its own.
    """
    issues = []
    for family, (title, rules) in FAMILIES.items():
        members = [f for f in findings if f["rule_id"] in rules]
        if not members:
            continue
        opened = [f for f in members if not f["resolved"]]
        basis = opened or members
        sources = sorted({f["source"] for f in basis})
        statuses = {f["status"] for f in basis}
        confidence = ("observed" if "dynamic_confirmed" in statuses else
                      "corroborated" if len(sources) > 1 else
                      "hypothesis" if statuses == {"needs_review"} else "single_source")
        severity = min((f["severity"] for f in basis),
                       key=("critical", "high", "medium", "low", "info").index)
        issues.append({
            "issue_id": f"I-{family}", "title": title, "severity": severity,
            "state": ("resolved" if not opened else
                      "blocking" if any(f["blocking"] for f in opened) else "open"),
            "confidence": confidence, "sources": sources,
            "exploitability": min((f["exploitability"]["class"] for f in basis),
                                  key=CLASS_ORDER.__getitem__),
            "corroborated": len(sources) > 1,
            "cwe": sorted({f["cwe_id"] for f in basis if f["cwe_id"]}),
            "cve": sorted({c["id"] for f in basis if f["source"] == "inventory"
                           for c in f["enrichment"]["candidate_cves"]})[:50],
            "attack": sorted({t["id"] for f in basis if f["source"] == "log"
                              for t in f["enrichment"]["attack_techniques"]}),
            "controls": sorted({f["control"] for f in basis}),
            "remediation": [{"rule_id": r, "action": RULES[r].recommendation}
                            for r in sorted({f["rule_id"] for f in opened})],
            "retest": sorted({f"Nộp lại {PART_LABELS[f['source']]} gồm "
                              f"{f['location']['path'].rsplit('/', 1)[-1]}; {f['rule_id']} phải "
                              "không còn xuất hiện" for f in opened}),
            "findings": [{k: f[k] for k in (
                "finding_id", "rule_id", "title", "source", "severity", "status", "location",
                "cwe_id", "reason_codes", "evidence_ids", "review", "resolved", "blocking",
                "exploitability",
                "control")} for f in members],
        })
    order = {"blocking": 0, "open": 1, "resolved": 2}
    ranks = ("critical", "high", "medium", "low", "info")
    return sorted(issues, key=lambda i: (order[i["state"]], CLASS_ORDER[i["exploitability"]],
                                         ranks.index(i["severity"])))


def _contradictions(payload: dict[str, Any], reports: dict[str, Any], findings: list[dict],
                    controls: list[dict]) -> list[dict[str, str]]:
    """Two inputs that cannot both describe this build. Each one needs an answer from a person."""
    facts, out = payload["facts"], []
    rules_by_source: dict[str, set[str]] = {}
    for f in findings:
        rules_by_source.setdefault(f["source"], set()).add(f["rule_id"])
    channel = {"KN010", "KN012", "KN016"}
    seen = rules_by_source.get("capture", set()) & channel
    if "config" in reports and seen and not rules_by_source.get("config", set()) & channel:
        out.append({"id": "X-CONFIG", "control_id": "C08", "text": "Cấu hình nộp kèm không cho phép giao thức yếu, "
                    f"nhưng PCAP cho thấy đã dùng ({', '.join(sorted(seen))}). Hệ thống đang chạy "
                    "có thể dùng cấu hình khác."})
    # telemetry names a key by its ID or by "sha256:" + SHA-256(key ID)
    zombie = sorted(k for k in facts["retired_keys"] if {
        k, "sha256:" + hashlib.sha256(k.encode()).hexdigest()} & set(facts["keys_used"]))
    if zombie:
        out.append({"id": "X-KEY", "control_id": "C04", "text": "Inventory ghi khóa đã ngừng dùng, nhưng telemetry vẫn "
                    f"thấy mã hóa hoặc ký bằng khóa đó: {', '.join(zombie[:10])}."})
    if facts["component_names"] and facts["crypto_imports"]:
        absent = sorted(set(facts["crypto_imports"]) - set(facts["component_names"]))
        if absent:
            out.append({"id": "X-SBOM", "control_id": "C12", "text": "Mã nguồn dùng thư viện mật mã không có trong "
                        f"SBOM/lockfile: {', '.join(absent)}. Phần đối chiếu CVE bị thiếu."})
    status = {c["control_id"]: c["status"] for c in controls}
    if status["C11"] == "passed" and status["C06"] == "failed":
        out.append({"id": "X-TEST", "control_id": "C11", "text": "Test khởi động lại báo đạt, nhưng dữ liệu chạy thật có "
                    "nonce lặp. Bộ test chưa mô phỏng đúng cách dịch vụ khởi động lại."})
    if status["C10"] == "passed" and any(
            f["rule_id"] in ("KN005", "KN014") and not f["resolved"] for f in findings):
        out.append({"id": "X-TAG", "control_id": "C10", "text": "Test sửa tag báo đạt, nhưng vẫn có phát hiện về bỏ qua "
                    "hoặc lộ kết quả kiểm tra tag."})
    return out


def _gate(controls: list[dict], conflicts: list[dict], accepted: list[dict], intact: bool
          ) -> dict[str, Any]:
    by_status: dict[str, list[dict]] = {}
    for c in controls:
        by_status.setdefault(c["status"], []).append(c)
    reasons, to_pass = [], []
    if not intact:
        reasons.append("Chuỗi bằng chứng không hợp lệ, không dùng được kết quả này.")
    for c in by_status.get("failed", []):
        reasons.append(f"{c['control_id']} ({c['sr']}) vi phạm: {c['title']}.")
        to_pass.append(f"{c['control_id']}: sửa, rồi đánh giá lại với cùng loại tệp.")
    decision = "FAIL" if reasons else "PASS"
    waiting = [c for s in ("review", "missing_input", "partial") for c in by_status.get(s, [])]
    if waiting or conflicts or accepted:
        decision = "FAIL" if decision == "FAIL" else "CONDITIONAL"
    for c in by_status.get("review", []):
        if c["finding_ids"] or c["control_id"] == "C15":  # else only a contradiction, listed below
            reasons.append(f"{c['control_id']} ({c['sr']}) chờ người duyệt: "
                           f"{'; '.join(c['notes'])}.")
            to_pass.append(f"{c['control_id']}: sửa hoặc duyệt từng phát hiện còn mở.")
    absent = [c for c in by_status.get("missing_input", []) if not c["notes"]]
    if absent:
        reasons.append("Chưa đánh giá được vì thiếu tệp: "
                       + ", ".join(f"{c['control_id']} ({c['sr']})" for c in absent) + ".")
    for c in by_status.get("missing_input", []) + by_status.get("partial", []):
        if c["notes"]:
            reasons.append(f"{c['control_id']} ({c['sr']}) chưa đủ bằng chứng: "
                           f"{'; '.join(c['notes'])}.")
        to_pass.append(f"{c['control_id']}: nộp {c['provide']}.")
    for x in conflicts:
        reasons.append(f"Mâu thuẫn: {x['text']}")
        to_pass.append(f"{x['id']}: làm rõ hoặc nộp lại đầu vào đúng.")
    for c in by_status.get("not_applicable", []):
        reasons.append(f"{c['control_id']} được khai báo không áp dụng: {'; '.join(c['notes'])}.")
    for f in accepted:
        reasons.append(f"Rủi ro được {f['review']['reviewer']} chấp nhận đến "
                       f"{f['review'].get('expires_at') or 'khi xem lại'}: {f['rule_id']} tại "
                       f"{f['location']['path']}.")
        to_pass.append(f"{f['control']}: sửa {f['rule_id']} tại {f['location']['path']}.")
    if decision == "PASS":
        reasons.append("Mọi kiểm tra bắt buộc đều có bằng chứng và không còn phát hiện mở.")
    return {"decision": decision, "reasons": reasons, "to_pass": to_pass,
            "checks": {s: len(by_status.get(s, [])) for s in CHECK_ORDER},
            "requires_human_signoff": True,
            "note": "Kết luận chỉ áp dụng cho đúng bộ tệp có input_digest này. AI không tham gia."}


def _steps(payload: dict[str, Any], body: dict[str, Any], findings: list[dict]
           ) -> list[dict[str, Any]]:
    """The run log in the order of the topic's workflow: what went in, what came out."""
    parts, routing = payload["parts"], payload["routing"]
    target, facts = payload["target"], payload["facts"]

    def scan(n: int, name: str, kinds: tuple[str, ...], extra: str = "") -> dict[str, Any]:
        here = [k for k in kinds if k in parts]
        count = sum(1 for f in findings if f["source"] in here)
        return {"step": n, "name": name,
                "status": ("skipped" if not here and not extra else
                           "error" if any("error" in parts[k] for k in here) else "done"),
                "input": ", ".join(f"{PART_LABELS[k]} ({sum(v == k for v in routing.values())} tệp)"
                                   for k in here) or "không có",
                "output": (f"{count} phát hiện" if here else "không chạy") + extra}

    kinds: dict[str, int] = {}
    for kind in routing.values():
        kinds[kind] = kinds.get(kind, 0) + 1
    checks = body["gate"]["checks"]
    retest = body["retest"]
    tests = facts["tests"]
    return [
        {"step": 1, "name": "Xác nhận phạm vi", "status": "done" if target else "partial",
         "input": "target.yaml" if target else "không có target.yaml",
         "output": (f"{target['name']} {target['version']} · {target['environment']} · cho phép bởi "
                    f"{target['authorized_by']} tới {target['expires_at'][:10]}" if target else
                    "chỉ phân tích thụ động, chưa gắn với bản build nào")},
        {"step": 2, "name": "Kiểm kê", "status": "done", "input": f"{len(routing)} tệp",
         "output": ", ".join(f"{v} {k}" for k, v in sorted(kinds.items()))
                   + (f"; thư viện mật mã trong mã: {', '.join(facts['crypto_imports'])}"
                      if facts["crypto_imports"] else "")},
        {"step": 3, "name": "Lập kế hoạch theo yêu cầu", "status": "done",
         "input": "SR-01–SR-08 và các loại tệp đã có",
         "output": f"{len(CONTROLS)} kiểm tra: "
                   f"{len(CONTROLS) - checks['missing_input'] - checks['not_applicable']} chạy được, "
                   f"{checks['missing_input']} thiếu đầu vào, {checks['not_applicable']} không áp dụng"},
        scan(4, "Phân tích tĩnh và cấu hình", ("source", "config", "keys", "posture")),
        scan(5, "Phân tích hành vi lúc chạy", ("capture", "telemetry"),
             f"; {len(tests)} kết quả test của nhóm phát triển" if tests else ""),
        scan(6, "Đối chiếu phụ thuộc với CVE và KEV", ("inventory",)),
        scan(7, "Săn tìm truy cập bất thường", ("log",)),
        {"step": 8, "name": "Hợp nhất bằng chứng", "status": "done",
         "input": f"{len(findings)} phát hiện từ {len(parts)} nguồn",
         "output": f"{len(body['issues'])} vấn đề, "
                   f"{sum(i['corroborated'] for i in body['issues'])} có từ hai nguồn trở lên, "
                   f"{len(body['contradictions'])} mâu thuẫn"},
        {"step": 9, "name": "Sửa và kiểm tra lại", "status": "done" if retest else "skipped",
         "input": payload["baseline_id"] or "không có lần đánh giá trước",
         "output": ("đã sửa {fixed}, còn lại {persisting}, mới {new}, chưa kiểm tra lại "
                    "{not_rechecked}".format(**retest["summary"]) if retest else
                    "hướng dẫn sửa và kiểm tra lại nằm trong từng vấn đề")},
        {"step": 10, "name": "Cổng phát hành", "status": "done",
         "input": f"{len(CONTROLS)} kiểm tra, {len(body['contradictions'])} mâu thuẫn",
         "output": body["gate"]["decision"] + (
             ", chờ người duyệt ký" if not body["signoff"] else
             " · chữ ký cũ không còn khớp" if body["signoff"].get("stale") else
             f" · {body['signoff']['decision']} bởi {body['signoff']['reviewer']}")},
    ]


__all__ = ["CONTROLS", "FAMILIES", "AssessmentRejected", "AssessmentService", "BundleRejected",
           "collect_facts", "parse_junit", "parse_target"]
