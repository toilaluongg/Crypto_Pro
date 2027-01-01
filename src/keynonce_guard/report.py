"""Deterministic security report built only from stored scans and evidence (never from an LLM).

Formats: JSON (machine-readable), self-contained HTML, SARIF 2.1.0 (CI integration).
"""

from __future__ import annotations

import hashlib
import html
import json
from dataclasses import asdict
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any
from uuid import uuid4

from . import __version__
from .config import Settings
from .exploitability import EXPLOITABLE, LABELS, LIKELY, assess
from .exploitability import ORDER as CLASS_ORDER
from .intel import enrich, load_intel
from .models import FindingStatus, Severity
from .review import NON_BLOCKING, effective_review
from .rules import RULES
from .storage import EvidenceStore
from .validation import load_validation

TRACE_PATH = Path(__file__).resolve().parent / "resources" / "traceability.json"
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SECRET_SETTINGS = {"ai_api_key"}


class ReportError(ValueError):
    pass


@lru_cache(maxsize=1)
def load_traceability() -> dict[str, Any]:
    return json.loads(TRACE_PATH.read_text(encoding="utf-8"))


def config_fingerprint(settings: Settings) -> str:
    public = {k: str(v) for k, v in asdict(settings).items()
              if k not in SECRET_SETTINGS and k != "db_path"}
    return "sha256:" + hashlib.sha256(
        json.dumps(public, sort_keys=True).encode()).hexdigest()


def _canonical(data: Any) -> bytes:
    return json.dumps(data, sort_keys=True, ensure_ascii=False, default=str).encode()


def release_gate(findings: list[dict], integrity_valid: bool, limitations: list[str],
                 coverage: dict | None = None) -> dict:
    """Advisory PASS / CONDITIONAL / FAIL; a human must still sign off."""
    reasons: list[str] = []

    def decision_of(f: dict) -> str | None:
        return (f.get("review") or {}).get("decision")

    def resolved(f: dict) -> bool:
        # A human review never edits the finding; it only decides whether it still blocks.
        return f["status"] == FindingStatus.FIXED or decision_of(f) in NON_BLOCKING

    def observed(f: dict) -> bool:
        # Seen at run time is not enough: the evidence must also show that it can be used.
        return f["status"] == FindingStatus.DYNAMIC_CONFIRMED and (
            f.get("exploitability", {}).get("class", EXPLOITABLE) == EXPLOITABLE)

    high = (Severity.CRITICAL, Severity.HIGH)
    blocking = [f for f in findings if not resolved(f) and f["severity"] in high
                and (observed(f)
                     or decision_of(f) == "confirmed")]
    if not integrity_valid:
        reasons.append("Evidence chain không hợp lệ: không thể dựa vào kết quả.")
    if blocking:
        reasons.append(f"{len(blocking)} lỗi high/critical khai thác được, đã thấy lúc chạy hoặc "
                       "được người duyệt xác nhận.")
    exploited = [f for f in findings if "CISA_KEV_KNOWN_EXPLOITED" in f.get("reason_codes", [])
                 and not resolved(f)]
    if exploited:
        reasons.append(f"{len(exploited)} component có version nằm trong range của CVE thuộc "
                       "CISA KEV (đang bị khai thác thực tế).")
    expired = [f for f in findings if decision_of(f) == "expired"]
    if expired:
        reasons.append(f"{len(expired)} chấp nhận rủi ro đã hết hạn, finding mở lại.")
    open_items = [f for f in findings if not resolved(f)
                  and f.get("exploitability", {}).get("counts", True)]
    decision = "FAIL" if reasons else "PASS"
    if decision == "PASS" and open_items:
        decision = "CONDITIONAL"
        kinds = [f.get("exploitability", {}).get("class") for f in open_items]
        proven, likely = kinds.count(EXPLOITABLE), kinds.count(LIKELY)
        reasons.append(f"{len(open_items)} phát hiện còn mở cần người duyệt"
                       + (f", trong đó {proven} lỗi khai thác được." if proven
                          else f", trong đó {likely} nghi là lỗi theo mã nguồn." if likely
                          else ", chưa cái nào chứng minh được là khai thác được."))
    if coverage and coverage.get("status") != "complete":
        if decision == "PASS":
            decision = "CONDITIONAL"
        reasons.append(f"Độ phủ inventory {coverage.get('checked', 0)}/"
                       f"{coverage.get('declared', 0)} mục "
                       f"({coverage.get('checked_ratio', 0) * 100:.2f}%): phần chưa đối chiếu "
                       "chưa được xác minh.")
    if decision == "PASS" and limitations:
        decision = "CONDITIONAL"
        reasons.append("Có giới hạn phạm vi phân tích cần người duyệt chấp nhận.")
    if decision == "PASS":
        reasons.append("Không có finding trong phạm vi input đã cung cấp.")
    reviewers = sorted({(f.get("review") or {}).get("reviewer") for f in findings
                        if f.get("review")} - {None})
    return {
        "decision": decision,
        "reasons": reasons,
        "reviewed": sum(1 for f in findings if f.get("review")),
        "unreviewed_high": sum(1 for f in findings if not f.get("review")
                               and f["severity"] in high and not resolved(f)),
        "reviewers": reviewers,
        "requires_human_signoff": True,
        "note": "Quyết định là khuyến nghị dựa trên rule xác định; không chứng minh hệ thống an "
                "toàn ngoài phạm vi input. AI không tham gia quyết định.",
    }


def _limitations(kind: str, metadata: dict) -> list[str]:
    items: list[str] = []
    stats = metadata.get("stats", {})
    if kind == "probe":
        for target in metadata.get("probe_targets", []):
            label = f"{target.get('host')}:{target.get('port')}"
            if target.get("decision") != "allow":
                items.append(f"{label}: không probe ({target.get('reason')}).")
            elif not target.get("protocol"):
                items.append(f"{label}: không kết nối được hoặc giao thức không nhận diện.")
            elif target.get("results") and all(r.get("error") for r in target["results"]
                                               if r.get("variant") in ("tls-default",
                                                                       "ssh-kexinit")):
                items.append(f"{label}: handshake chính thất bại, kết quả có thể thiếu.")
    if kind == "config":
        items.append("File cấu hình chỉ cho biết điều được phép; cần probe hoặc capture để xác "
                     "nhận endpoint thực sự thương lượng như vậy.")
        unknown = [p for p, kinds in metadata.get("recognized", {}).items()
                   if kinds == ["not recognized"]]
        if unknown:
            items.append("File không nhận diện được loại cấu hình: " + ", ".join(unknown[:20]))
    if kind == "posture":
        items.append("Tệp hạ tầng và chứng chỉ cho biết điều đã khai báo; chưa chứng minh đó là "
                     "trạng thái đang chạy (terraform plan, kubectl get hoặc chứng chỉ máy chủ gửi).")
        items.append("Chỉ đọc Terraform (AWS, GCP, OpenStack), manifest Kubernetes và Istio; "
                     "CloudFormation, Helm chưa render, Pulumi và Ansible chưa được đọc.")
        unknown = [p for p, kind_ in metadata.get("recognized", {}).items()
                   if kind_ == "not recognized"]
        if unknown:
            items.append("Tệp không nhận diện được: " + ", ".join(unknown[:20]))
    if kind == "keys":
        keys = metadata.get("keys", {})
        items.append("Chỉ dựa trên metadata khóa đã export; không chứng minh khóa còn được dùng hay "
                     "đã lộ. Ngày được so với thời điểm quét "
                     f"{keys.get('evaluated_at', '')}.")
        unknown = [p for p, kind_ in keys.get("recognized", {}).items()
                   if kind_ == "not recognized"]
        if unknown:
            items.append("File không nhận dạng là inventory khóa: " + ", ".join(unknown[:20]))
        if keys.get("provider_managed"):
            items.append(f"{keys['provider_managed']} khóa do nhà cung cấp quản lý: chỉ kiểm trạng "
                         "thái thu hồi, không kiểm owner/rotation.")
    if kind == "sbom":
        deps = metadata.get("dependencies", {})
        cov = deps.get("coverage") or {}
        if cov and cov.get("status") != "complete":
            items.append(f"Độ phủ: {cov.get('checked', 0)}/{cov.get('declared', 0)} mục được đối "
                         f"chiếu ({cov.get('checked_ratio', 0) * 100:.2f}%); "
                         f"{cov.get('unchecked', 0)} chưa tra được, {cov.get('unpinned', 0)} "
                         f"không ghim version, {cov.get('without_purl', 0)} không có PURL hỗ trợ.")
        if deps.get("components_without_purl"):
            items.append("Mục SBOM không có PURL được hỗ trợ, không kiểm tra: "
                         + ", ".join(deps["components_without_purl"][:20]))
        items.append("Chỉ đối chiếu component khai báo trong SBOM/lockfile với advisory OSV; chưa "
                     "chứng minh đoạn code lỗi được gọi tới (reachability) trong ứng dụng.")
        if deps.get("unpinned_components"):
            items.append("Component không ghim version, không kết luận được: "
                         + ", ".join(deps["unpinned_components"][:20]))
        if deps.get("unchecked_components"):
            items.append("Component chưa tra được advisory (offline/không có trong cache): "
                         + ", ".join(deps["unchecked_components"][:20]))
        if deps.get("offline"):
            items.append("Chạy offline: dùng cache cục bộ và snapshot đã ghim, có thể thiếu "
                         "advisory mới hơn snapshot.")
        if deps.get("online_error"):
            items.append(f"Không truy cập được OSV/KEV: {deps['online_error']}")
        for error in deps.get("parse_errors", [])[:10]:
            items.append(f"Không đọc được inventory: {error}")
    if kind == "hunt":
        hunt = metadata.get("hunt", {})
        items.append("Finding hunting là giả thuyết (needs_review) dựa trên sự kiện khớp analytic, "
                     "không phải bằng chứng compromise; cần điều tra viên xác nhận.")
        baseline = hunt.get("baseline", {})
        if baseline.get("source") == "learned":
            items.append("Baseline học từ nửa đầu khoảng thời gian của chính log (từ "
                         f"{baseline.get('judged_from')} mới đánh giá KN021/KN025); nếu kẻ tấn "
                         "công đã có mặt trong nửa đầu thì baseline bị nhiễm. Nên cung cấp "
                         "baseline.yaml do chủ hệ thống duyệt.")
        unknown = [p for p, seen in hunt.get("formats", {}).items()
                   if set(seen) <= {"unrecognized", "unsupported", "malformed"}]
        if unknown:
            items.append("File không nhận diện được định dạng log: " + ", ".join(unknown[:20]))
        for error in hunt.get("parse_errors", [])[:10]:
            items.append(f"Không đọc được log: {error}")
    if kind in ("capture", "hunt"):
        runs = (stats.get("runs") if kind == "capture"
                else metadata.get("hunt", {}).get("runs")) or {}
        file_count = stats.get("files", len(runs.get("unassigned_files", [])))
        if runs and runs.get("run_count_status") == "unknown":
            items.append(f"Chưa xác định được lần chạy: {file_count} tệp không có "
                         "runs.json, thư mục theo lần chạy hay tên dạng run-N; không suy ra số lần "
                         "chạy từ số tệp.")
        elif runs.get("unassigned_files"):
            items.append("Tệp chưa gán được lần chạy: " + ", ".join(runs["unassigned_files"][:20]))
        for skipped, kept in list((runs.get("duplicate_files") or {}).items())[:20]:
            items.append(f"{skipped} trùng nội dung với {kept}: bỏ qua, không đếm trùng.")
    if kind in ("capture", "probe"):
        if stats.get("tls_not_decrypted") and kind == "capture":
            items.append(f"{stats['tls_not_decrypted']} phiên TLS không giải mã được (thiếu "
                         "keylog): chỉ kiểm tra metadata handshake và nonce explicit.")
        inventory = sorted(p for p, level in stats.get("analysis_coverage", {}).items()
                           if level == "inventory only")
        if inventory:
            items.append("Giao thức chỉ được kiểm kê, chưa phân tích sâu: " + ", ".join(inventory))
        if stats.get("stream_gaps"):
            items.append(f"{stats['stream_gaps']} khoảng trống TCP (mất gói) có thể che finding.")
        for warning in stats.get("warnings", [])[:10]:
            items.append(f"Cảnh báo parser: {warning}")
    if kind == "source" and metadata.get("parse_errors"):
        items.append(f"{metadata['parse_errors']} mục mã nguồn không parse được hoặc chưa phân tích hết.")
    if kind == "source" and metadata.get("java_entry_points_without_calls"):
        items.append(f"{metadata['java_entry_points_without_calls']} phương thức Java chỉ được phân tích "
                     "riêng lẻ, không lần theo lời gọi hàm (hết ngân sách).")
    if kind == "source" and metadata.get("js_entry_points_without_calls"):
        items.append(f"{metadata['js_entry_points_without_calls']} hàm JavaScript/TypeScript chỉ được "
                     "phân tích riêng lẻ, không lần theo lời gọi hàm (hết ngân sách).")
    if kind == "source" and (skipped := metadata.get("js_files_skipped")):
        if skipped.get("minified"):
            items.append(f"{skipped['minified']} tệp JavaScript đã minify hoặc đóng gói, chưa phân tích.")
        names = {"vendored": "trong node_modules", "built": "bản biên dịch trùng với mã nguồn",
                 "declarations": "chỉ khai báo kiểu"}
        if any(skipped.get(k) for k in names):
            items.append("Tệp JavaScript/TypeScript bỏ qua có chủ đích: " + ", ".join(
                f"{skipped[k]} {names[k]}" for k in names if skipped.get(k)) + ".")
    return items


SCOPE_DISCLAIMER = ("Kết luận chỉ áp dụng cho input đã cung cấp; không suy rộng thành production "
                    "accuracy.")


# True of every scan of that kind, so they say nothing about this input. Any other limitation is a
# gap in what was supplied or read; the release assessment treats it as missing evidence.
STANDING_LIMITATIONS = ("Tệp JavaScript/TypeScript bỏ qua có chủ đích", "File cấu hình chỉ cho biết", "Chỉ dựa trên metadata khóa",
                        "Finding hunting là giả thuyết", "Chỉ đối chiếu component khai báo",
                        SCOPE_DISCLAIMER)


def also_in(evidence: dict[str, Any]) -> list[str]:
    """Other places of the same mistake: another build of the file, a secret that is passed on."""
    facts = evidence.get("facts")
    passed = facts.get("passed_to") if isinstance(facts, dict) else None
    return [str(p) for p in [*(evidence.get("also_in") or []), *(passed or [])]]


def build_report(store: EvidenceStore, scan_id: str, settings: Settings) -> dict[str, Any]:
    result = store.get_scan(scan_id)
    if result is None:
        raise ReportError("Không tìm thấy scan")
    summary, findings = result
    metadata = store.get_scan_metadata(scan_id)
    kind = metadata.get("kind") or {"S": "source", "TS": "telemetry", "CS": "capture",
                                         "PS": "probe", "CF": "config",
                                         "SB": "sbom", "HT": "hunt", "KL": "keys"}.get(
        scan_id.split("-", 1)[0], "unknown")
    integrity = store.verify_evidence_integrity()
    integrity_valid = bool(integrity.get("valid"))
    trace = load_traceability()
    rows: list[dict[str, Any]] = []
    for finding in sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9),
                                                    f.rule_id, f.finding_id)):
        evidence = store.evidence_for_finding(finding.finding_id)
        rule_trace = trace["rules"].get(finding.rule_id, {})
        review = effective_review(evidence)
        rows.append({
            "finding_id": finding.finding_id,
            "rule_id": finding.rule_id,
            "title": RULES[finding.rule_id].title_vi if finding.rule_id in RULES else "",
            "category": finding.category,
            "cwe_id": finding.cwe_id,
            "severity": finding.severity,
            "confidence": finding.confidence,
            "status": finding.status,
            "reported_status": finding.status if integrity_valid else "not_verified",
            "location": finding.location.model_dump(),
            "also_in": also_in(finding.evidence),
            "reason_codes": finding.evidence.get("reason_codes", []),
            "runs": finding.evidence.get("runs"),
            "occurrence_count": finding.evidence.get("occurrence_count", 1),
            "evidence_scope": finding.evidence.get("evidence_scope"),
            "review": review,
            "exploitability": assess(finding.rule_id, finding.evidence,
                                     review=(review or {}).get("decision"), probed=kind == "probe"),
            "evidence_ids": [e.evidence_id for e in evidence],
            "evidence_digests": [e.record_digest for e in evidence],
            "recommendation": finding.recommendation,
            "component": finding.evidence.get("component"),
            "key": finding.evidence.get("key"),
            "hunt": ({k: finding.evidence.get(k) for k in (
                "subject", "operations", "event_ids", "first_seen", "last_seen", "regions",
                "processes", "distinct_resources")} if "subject" in finding.evidence else None),
            "recommended_version": finding.evidence.get("recommended_version"),
            "enrichment": enrich(finding),
            "traceability": {
                "threat": rule_trace.get("threat"),
                "threat_text": trace["threats"].get(rule_trace.get("threat", ""), ""),
                "requirement": rule_trace.get("requirement"),
                "requirement_text": trace["requirements"].get(
                    rule_trace.get("requirement", ""), ""),
                "tests": rule_trace.get("tests", []),
            },
        })
    rows.sort(key=lambda r: CLASS_ORDER[r["exploitability"]["class"]])  # stable: severity within
    limitations = _limitations(kind, metadata)
    counts: dict[str, dict[str, int]] = {
        "severity": {}, "status": {}, "exploitability": dict.fromkeys(CLASS_ORDER, 0)}
    for row in rows:
        counts["severity"][row["severity"]] = counts["severity"].get(row["severity"], 0) + 1
        counts["status"][row["status"]] = counts["status"].get(row["status"], 0) + 1
        counts["exploitability"][row["exploitability"]["class"]] += 1
    techniques: dict[str, dict[str, Any]] = {}
    for row in rows:
        for tech in row["enrichment"]["attack_techniques"]:
            entry = techniques.setdefault(tech["id"], {**tech, "finding_ids": []})
            entry["finding_ids"].append(row["finding_id"])
    content = {
        "schema_version": "1.0",
        "tool": {"name": "KeyNonce Guard", "version": __version__,
                 "analyzer_version": summary.analyzer_version,
                 "tool_id": metadata.get("tool_id"),
                 "intel_snapshot": load_intel()["snapshot_id"]},
        "config_fingerprint": config_fingerprint(settings),
        "validation_corpus": ({k: load_validation().get(k) for k in (
            "corpus_digest", "corpus", "note")} if load_validation() else None),
        "scan": {**summary.model_dump(mode="json"), "kind": kind,
                 "target_digests": metadata.get("target_digests", {}),
                 "bundle_digest": metadata.get("bundle_digest"),
                 "stats": (metadata.get("stats", {}) if kind != "hunt" else
                           {"runs": metadata.get("hunt", {}).get("runs") or {}})},
        "integrity": {"verdict": "verified" if integrity_valid else "not_verified",
                      **integrity},
        "summary": {"finding_count": len(rows), **counts},
        "release_gate": release_gate(rows, integrity_valid, limitations,
                                     metadata.get("dependencies", {}).get("coverage")
                                     if kind == "sbom" else None),
        "findings": rows,
        "threat_hunting": sorted(techniques.values(), key=lambda t: t["id"]),
        "probe": ({"scope": metadata.get("scope"), "targets": metadata.get("probe_targets", [])}
                  if kind == "probe" else None),
        "dependencies": ({k: metadata.get("dependencies", {}).get(k) for k in (
            "formats", "component_count", "ecosystems", "assessment_counts", "kev_provenance",
            "offline", "coverage", "unchecked_components", "components_without_purl")}
            if kind == "sbom" else None),
        "keys": ({k: metadata.get("keys", {}).get(k) for k in (
            "key_count", "states", "sources", "reason_counts", "policy", "evaluated_at",
            "provider_managed")} if kind == "keys" else None),
        "hunt": ({k: metadata.get("hunt", {}).get(k) for k in (
            "formats", "event_count", "operations", "sources", "time_range", "baseline")}
            if kind == "hunt" else None),
        "limitations": [*limitations, SCOPE_DISCLAIMER],
        "ai_policy": "Report không chứa văn bản do AI sinh; AI chỉ giải thích trong UI/API và "
                     "không đổi status/severity/confidence.",
    }
    return {
        "report_id": f"R-{uuid4().hex[:12]}",
        "generated_at": datetime.now(UTC).isoformat(),
        "content_digest": "sha256:" + hashlib.sha256(_canonical(content)).hexdigest(),
        **content,
    }


# ------------------------------------------------------------------ renderers
def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value))


GATE_COLORS = {"PASS": "#13795b", "CONDITIONAL": "#9a6700", "FAIL": "#b42318"}


def _exploit_html(x: dict[str, Any]) -> str:
    lines = ([f"Ai: {x['attacker']}", f"Được gì: {x['gain']}", f"Điều kiện: {x['requires']}",
              f"Căn cứ: {x['basis']}", f"Cần trả lời: {x['question']}"]
             if x["class"] in (EXPLOITABLE, LIKELY) else
             [f"Cần trả lời: {x['question']}"] if x["question"] else [x["basis"]])
    return f"<b class='x-{_e(x['class'])}'>{_e(x['label'])}</b><br><small>" + "<br>".join(
        _e(line) for line in lines if not line.endswith(": ")) + "</small>"


def render_html(report: dict[str, Any]) -> str:
    gate = report["release_gate"]
    scan = report["scan"]
    rows = []
    for f in report["findings"]:
        cves = ", ".join(f"{c['id']}{' [KEV]' if c.get('kev') else ''} ({c['match']})"
                         for c in f["enrichment"]["candidate_cves"][:12])
        if len(f["enrichment"]["candidate_cves"]) > 12:
            cves += f" … +{len(f['enrichment']['candidate_cves']) - 12}"
        attack = ", ".join(f"{t['id']} {t['name']}" for t in f["enrichment"]["attack_techniques"])
        rows.append(
            f"<tr><td><b>{_e(f['rule_id'])}</b><br><small>{_e(f['finding_id'])}</small></td>"
            f"<td>{_e(f['title'])}<br><small>{_e(', '.join(f['reason_codes']))}</small>"
            f"<br>{_exploit_html(f['exploitability'])}</td>"
            f"<td><span class='sev sev-{_e(f['severity'])}'>{_e(f['severity'])}</span></td>"
            f"<td>{_e(f['reported_status'])}"
            + (f"<br><b>Duyệt: {_e(f['review']['decision'])}</b><br><small>"
               f"{_e(f['review']['reviewer'])} · {_e(f['review']['reviewed_at'][:10])}"
               + (f" · hạn {_e(f['review']['expires_at'])}" if f['review'].get('expires_at')
                  else "")
               + f"<br>{_e(f['review']['reason'])}</small>" if f.get("review") else "")
            + f"</td><td>{_e(f['cwe_id'] or '—')}</td>"
            f"<td>{_e(f['location']['path'])}:{_e(f['location']['line'])}"
            f"{''.join(f'<br><small>cũng ở {_e(p)}</small>' for p in f['also_in'][:5])}</td>"
            f"<td>{_e(cves or '—')}<br><small>{_e(attack)}</small></td>"
            f"<td>{_e(f['recommendation'])}"
            + (f"<br><b>{_e(f['component']['purl'])} → nâng lên "
               f"{_e(f.get('recommended_version') or 'bản đã vá')}</b>"
               if f.get("component") else "")
            + (f"<br><b>{_e(f['hunt']['subject'])}</b> — event "
               f"{_e(', '.join(f['hunt']['event_ids'][:5]))} ({_e(f['hunt']['first_seen'])})"
               if f.get("hunt") else "")
            + "<br><small>"
            f"{_e(f['traceability']['threat'])} → "
            f"{_e(f['traceability']['requirement'])}; evidence "
            f"{_e(', '.join(f['evidence_ids']))}</small></td></tr>"
        )
    classes = " · ".join(f"{LABELS[k]}: <b>{v}</b>"
                         for k, v in report["summary"]["exploitability"].items())
    coverage = "".join(
        f"<tr><td>{_e(p)}</td><td>{_e(scan['stats'].get('protocols', {}).get(p))}</td>"
        f"<td>{_e(level)}</td></tr>"
        for p, level in scan.get("stats", {}).get("analysis_coverage", {}).items()
    )
    hunts = "".join(
        f"<tr><td>{_e(t['id'])} {_e(t['name'])}</td><td>{_e((t.get('hunt') or {}).get('hypothesis'))}"
        f"</td><td>{_e((t.get('hunt') or {}).get('benign_control'))}</td>"
        f"<td>{_e(len(t['finding_ids']))}</td></tr>"
        for t in report["threat_hunting"]
    )
    probe_rows = ""
    probe = report.get("probe") or {}
    for target in probe.get("targets", []):
        for result in target.get("results") or [{}]:
            outcome = ("chấp nhận" if result.get("accepted") else
                       result.get("banner") or result.get("error") or
                       (f"từ chối (alert {result.get('alert')})" if result else target["reason"]))
            probe_rows += (
                f"<tr><td>{_e(target['host'])}:{_e(target['port'])}<br><small>"
                f"{_e(target.get('address') or '')} {_e(target.get('decision'))}</small></td>"
                f"<td>{_e(result.get('variant', '—'))}</td><td>{_e(result.get('offered', ''))}"
                f"</td><td>{_e(outcome)}</td><td>{_e(result.get('version') or '')} "
                f"{_e(result.get('cipher_suite') or '')}</td></tr>")
    scope = probe.get("scope") or {}
    probe_html = (
        f"<section><h2>Probe endpoint (scope: {_e(scope.get('name'))}, cấp quyền bởi "
        f"{_e(scope.get('authorized_by'))}, hết hạn {_e(scope.get('expires_at'))})</h2>"
        "<table><thead><tr><th>Target</th><th>Phép thử</th><th>Đề nghị</th><th>Kết quả</th>"
        f"<th>Thương lượng</th></tr></thead><tbody>{probe_rows}</tbody></table></section>"
        if probe else "")
    runs = scan.get("stats", {}).get("runs") or {}
    unit = runs.get("unit", "packets")
    run_rows = "".join(
        f"<tr><td>{_e(run)}</td><td>{_e(', '.join(info['files']))}</td><td>{_e(info.get(unit, 0))}"
        f"</td><td>{_e(len(info['finding_ids']))}</td></tr>"
        for run, info in sorted(runs.get("runs", {}).items()))
    runs_html = (
        f"<section><h2>Lần chạy ({_e(runs.get('run_count'))}, {_e(runs.get('run_count_status'))}"
        f")</h2><table><thead><tr><th>Lần chạy</th><th>Tệp</th>"
        f"<th>{'Sự kiện' if unit == 'events' else 'Gói'}</th><th>Finding</th></tr></thead><tbody>{run_rows or '<tr><td colspan=4>Chưa xác định được lần chạy.</td></tr>'}"
        f"</tbody></table><p><small>{_e(runs.get('note'))}</small></p></section>" if runs else "")
    cov = (report.get("dependencies") or {}).get("coverage") or {}
    unchecked_list = ", ".join((report.get("dependencies") or {}).get("unchecked_components")
                               or [])[:2000]
    coverage_html = (
        f"<section><h2>Độ phủ inventory: {_e(cov.get('checked'))}/{_e(cov.get('declared'))} "
        f"({cov.get('checked_ratio', 0) * 100:.2f}%) · {_e(cov.get('status'))}</h2>"
        f"<p>{_e(cov.get('unchecked'))} chưa tra được · {_e(cov.get('unpinned'))} không ghim "
        f"version · {_e(cov.get('without_purl'))} không có PURL hỗ trợ · "
        f"{_e(cov.get('unreadable_files'))} tệp không đọc được.</p>"
        f"<p><small>{_e(cov.get('note'))}</small></p>"
        + (f"<details><summary>Mục chưa đối chiếu</summary><p><small>{_e(unchecked_list)}"
           f"</small></p></details>" if unchecked_list else "")
        + "</section>" if cov else "")
    keys = report.get("keys") or {}
    key_rows = "".join(
        f"<tr><td><code>{_e((f.get('key') or {}).get('key_id'))}</code></td>"
        f"<td>{_e((f.get('key') or {}).get('source'))}</td>"
        f"<td>{_e((f.get('key') or {}).get('owner') or '—')}</td>"
        f"<td>{_e(', '.join(f['reason_codes']))}</td><td>{_e(f['severity'])}</td></tr>"
        for f in report["findings"] if f.get("key"))
    keys_html = (
        f"<section><h2>Vòng đời khóa: {_e(keys.get('key_count'))} khóa · "
        f"{_e(len(report['findings']))} có vấn đề</h2>"
        f"<p>Nguồn: {_e(', '.join(keys.get('sources') or []))} · trạng thái "
        f"{_e(json.dumps(keys.get('states') or {}, ensure_ascii=False))} · chính sách rotation tối đa "
        f"{_e((keys.get('policy') or {}).get('max_rotation_days'))} ngày.</p>"
        f"<table><thead><tr><th>Khóa</th><th>Nguồn</th><th>Owner</th><th>Lý do</th>"
        f"<th>Severity</th></tr></thead><tbody>"
        f"{key_rows or '<tr><td colspan=5>Không có khóa vi phạm chính sách.</td></tr>'}"
        f"</tbody></table></section>" if keys else "")
    digests = "".join(f"<li><code>{_e(k)}</code> {_e(v)}</li>"
                      for k, v in sorted(scan.get("target_digests", {}).items())[:200])
    limitations = "".join(f"<li>{_e(item)}</li>" for item in report["limitations"])
    reasons = "".join(f"<li>{_e(item)}</li>" for item in gate["reasons"])
    color = GATE_COLORS.get(gate["decision"], "#334")
    return f"""<!doctype html>
<html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>KeyNonce Guard report {_e(scan['scan_id'])}</title>
<style>
body{{font:15px/1.5 system-ui,Segoe UI,sans-serif;color:#172033;margin:0;background:#f5f7fa}}
main{{max-width:1180px;margin:0 auto;padding:32px 24px}}
section{{background:#fff;border:1px solid #d7dee7;border-radius:10px;padding:20px;margin:16px 0}}
table{{width:100%;border-collapse:collapse;font-size:.9rem}}
th,td{{border-bottom:1px solid #e3e8ef;padding:8px;text-align:left;vertical-align:top}}
th{{background:#eef3f8}} small{{color:#5b6576}} code{{font-size:.85em}}
.gate{{display:inline-block;color:#fff;background:{color};border-radius:8px;padding:6px 14px;
font-weight:700;font-size:1.2rem}}
.sev{{border-radius:99px;padding:2px 8px;background:#eef3f8}}
.x-exploitable{{color:#912018}} .x-likely{{color:#b54708}} .x-unproven{{color:#7a5200}} .x-informational{{color:#52606d}}
.sev-high,.sev-critical{{background:#fde2e1;color:#912018}} .sev-medium{{background:#fef0c7}}
dl{{display:grid;grid-template-columns:220px 1fr;gap:4px 12px}} dt{{font-weight:600}}
</style></head><body><main>
<h1>Báo cáo bảo mật key/nonce — {_e(scan['scan_id'])}</h1>
<section><h2>Release gate</h2><span class="gate">{_e(gate['decision'])}</span>
<ul>{reasons}</ul><p>Người duyệt: {_e(', '.join(gate.get('reviewers') or []) or 'chưa có')} · {_e(gate.get('reviewed', 0))} finding đã duyệt · {_e(gate.get('unreviewed_high', 0))} finding high/critical còn mở chưa duyệt.</p>
<p><small>{_e(gate['note'])} Cần người duyệt ký xác nhận.</small></p></section>
<section><h2>Thông tin chạy</h2><dl>
<dt>Report ID</dt><dd>{_e(report['report_id'])}</dd>
<dt>Thời điểm (UTC)</dt><dd>{_e(report['generated_at'])}</dd>
<dt>Content digest</dt><dd><code>{_e(report['content_digest'])}</code></dd>
<dt>Loại scan</dt><dd>{_e(scan['kind'])} — {_e(scan['file_count'])} tệp</dd>
<dt>Công cụ</dt><dd>{_e(report['tool']['name'])} {_e(report['tool']['version'])} /
{_e(report['tool']['analyzer_version'])} / intel {_e(report['tool']['intel_snapshot'])}</dd>
<dt>Config fingerprint</dt><dd><code>{_e(report['config_fingerprint'])}</code></dd>
<dt>Corpus digest</dt><dd><code>{_e((report.get('validation_corpus') or {}).get('corpus_digest') or '—')}</code></dd>
<dt>Evidence integrity</dt><dd>{_e(report['integrity']['verdict'])}
({_e(report['integrity'].get('checked_records'))} bản ghi)</dd>
<dt>Bundle digest</dt><dd><code>{_e(scan.get('bundle_digest') or '—')}</code></dd>
</dl></section>
<section><h2>Phát hiện ({len(report['findings'])})</h2>
<p>{classes}. Chỉ nhóm đầu được gọi là lỗi.</p>
<table><thead><tr><th>Rule</th><th>Mô tả / lý do</th><th>Severity</th><th>Status</th><th>CWE</th>
<th>Vị trí</th><th>CVE ứng viên / ATT&amp;CK</th><th>Khắc phục / truy vết</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan=8>Không có finding trong phạm vi input.</td></tr>'}
</tbody></table></section>
{probe_html}
{runs_html}
{coverage_html}
{keys_html}
<section><h2>Threat hunting (ATT&amp;CK)</h2><table><thead><tr><th>Kỹ thuật</th><th>Giả thuyết</th>
<th>Cách loại trừ lành tính</th><th>Số finding</th></tr></thead><tbody>
{hunts or '<tr><td colspan=4>Không có kỹ thuật liên quan.</td></tr>'}</tbody></table></section>
{'<section><h2>Độ phủ giao thức</h2><table><thead><tr><th>Giao thức</th><th>Số luồng</th><th>Mức phân tích</th></tr></thead><tbody>' + coverage + '</tbody></table></section>' if coverage else ''}
<section><h2>Giới hạn</h2><ul>{limitations}</ul><p><small>{_e(report['ai_policy'])}</small></p>
</section>
<section><h2>Digest input</h2><ul>{digests or '<li>—</li>'}</ul></section>
</main></body></html>"""


SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note",
               "info": "note"}


def _sarif_level(f: dict[str, Any]) -> str:
    """Only an exploitable finding may be an error; what is not a weakness is a note."""
    kind = f["exploitability"]["class"]
    level = SARIF_LEVEL.get(f["severity"], "warning")
    if kind == "informational":
        return "note"
    return "warning" if kind in ("likely", "unproven") and level == "error" else level


def to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    used = sorted({f["rule_id"] for f in report["findings"]})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "KeyNonce Guard",
                "version": report["tool"]["version"],
                "rules": [{
                    "id": rule_id,
                    "name": RULES[rule_id].category,
                    "shortDescription": {"text": RULES[rule_id].title_vi},
                    "help": {"text": RULES[rule_id].recommendation},
                    "properties": {"cwe": RULES[rule_id].cwe_id},
                } for rule_id in used if rule_id in RULES],
            }},
            "automationDetails": {"id": report["scan"]["scan_id"]},
            "results": [{
                "ruleId": f["rule_id"],
                "level": _sarif_level(f),
                "message": {"text": f"{f['exploitability']['label']}: {f['title']} "
                                    f"({', '.join(f['reason_codes'])}). "
                                    + (f["exploitability"]["gain"] or f["exploitability"]["question"]
                                       or f["exploitability"]["basis"])},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f["location"]["path"]},
                    "region": {"startLine": max(1, int(f["location"]["line"]))},
                }}],
                "properties": {"status": f["reported_status"], "finding_id": f["finding_id"],
                               "exploitability": f["exploitability"]["class"],
                               "evidence_ids": f["evidence_ids"]},
                **({"suppressions": [{
                    "kind": "external", "status": "accepted",
                    "justification": f"{f['review']['decision']} by {f['review']['reviewer']}: "
                                     f"{f['review']['reason']}"}]}
                   if (f.get("review") or {}).get("decision") in NON_BLOCKING else {}),
            } for f in report["findings"]],
            "properties": {"release_gate": report["release_gate"]["decision"],
                           "content_digest": report["content_digest"]},
        }],
    }
