"""Human review (sign-off), before/after scan comparison and CI gating.

A review is appended to the evidence hash chain as a new record (tool ``human-review``); the
original finding is never edited. The release gate reads the latest review of each finding.
"""

from __future__ import annotations

import re
from datetime import UTC, date, datetime, timedelta
from typing import Any

from .models import EvidenceRecord, Finding
from .storage import EvidenceStore

REVIEW_TOOL = "human-review"
REVIEW_VERSION = "1.0"
DECISIONS = ("confirmed", "false_positive", "accepted_risk", "fixed")
NON_BLOCKING = {"false_positive", "accepted_risk", "fixed"}
MAX_RISK_DAYS = 365


class ReviewRejected(ValueError):
    pass


def _clean(value: object, name: str, limit: int) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]", " ", str(value or "")).strip()
    if not text:
        raise ReviewRejected(f"{name} là bắt buộc")
    return text[:limit]


def _expiry(value: object, now: datetime) -> str | None:
    if value in (None, ""):
        return None
    try:
        parsed = date.fromisoformat(str(value)[:10])
    except ValueError as exc:
        raise ReviewRejected("expires_at phải có dạng YYYY-MM-DD") from exc
    if parsed <= now.date():
        raise ReviewRejected("expires_at phải ở tương lai")
    if parsed > (now + timedelta(days=MAX_RISK_DAYS)).date():
        raise ReviewRejected(f"accepted_risk tối đa {MAX_RISK_DAYS} ngày")
    return parsed.isoformat()


def record_review(store: EvidenceStore, finding_id: str, decision: str, reviewer: str,
                  reason: str, expires_at: str | None = None,
                  now: datetime | None = None) -> EvidenceRecord:
    now = now or datetime.now(UTC)
    finding = store.get_finding(finding_id)
    if finding is None:
        raise KeyError(finding_id)
    if decision not in DECISIONS:
        raise ReviewRejected(f"decision phải là một trong {', '.join(DECISIONS)}")
    expiry = _expiry(expires_at, now)
    if decision == "accepted_risk" and expiry is None:
        raise ReviewRejected("accepted_risk bắt buộc có expires_at")
    if decision != "accepted_risk":
        expiry = None
    evidence = store.evidence_for_finding(finding_id)
    target = evidence[0].target_digest if evidence else "sha256:" + "0" * 64
    record = EvidenceRecord(
        run_id=finding.scan_id, target_digest=target, tool_id=REVIEW_TOOL,
        tool_version=REVIEW_VERSION, rule_id=finding.rule_id,
        observed={"decision": decision, "reviewer": _clean(reviewer, "reviewer", 120),
                  "reason": _clean(reason, "reason", 1000), "expires_at": expiry,
                  "reviewed_at": now.isoformat(), "finding_status_at_review": finding.status})
    return store.add_evidence(finding_id, record)


def effective_review(evidence: list[EvidenceRecord], now: datetime | None = None
                     ) -> dict[str, Any] | None:
    """Latest review of a finding; an expired accepted_risk is reported as ``expired``."""
    reviews = [e for e in evidence if e.tool_id == REVIEW_TOOL]
    if not reviews:
        return None
    latest = max(reviews, key=lambda e: (e.created_at, e.evidence_id))
    data = {**latest.observed, "evidence_id": latest.evidence_id,
            "history": len(reviews)}
    today = (now or datetime.now(UTC)).date()
    if data.get("decision") == "accepted_risk" and data.get("expires_at") and \
            date.fromisoformat(data["expires_at"]) <= today:
        data["decision"] = "expired"
    return data


# ------------------------------------------------------------------ compare
def finding_key(finding: Finding) -> str:
    """Stable identity across re-scans: version/frame numbers are deliberately excluded."""
    ev = finding.evidence
    component = ev.get("component") or {}
    if component:
        anchor = f"{component.get('ecosystem')}:{component.get('name')}"
    elif ev.get("subject"):
        anchor = str(ev["subject"])
    else:
        anchor = finding.location.path.rsplit("/", 1)[-1]
        reasons = ",".join(sorted(r for r in ev.get("reason_codes", [])
                                  if r != "CISA_KEV_KNOWN_EXPLOITED"))
        anchor = f"{anchor}|{reasons}"
    return f"{finding.rule_id}|{anchor}"


def _basename(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def _ports(finding: Finding) -> set[str]:
    """Service ports of a capture finding; addresses change between deployments, ports seldom."""
    return {str(e).split("/", 1)[0].rsplit(":", 1)[-1]
            for e in finding.evidence.get("endpoints") or []}


def _match(before: list[Finding], after: list[Finding]
           ) -> tuple[list[Finding], list[Finding], list[tuple[Finding, Finding]]]:
    """Pair findings one to one: gone, introduced, kept.

    Two findings can share a key (two keys in one file, the same leak on two links), so each one
    is paired on its own: the same service first, then the nearest line.
    """
    groups: dict[str, tuple[list[Finding], list[Finding]]] = {}
    for side, findings in enumerate((before, after)):
        for f in findings:
            groups.setdefault(finding_key(f), ([], []))[side].append(f)
    gone: list[Finding] = []
    introduced: list[Finding] = []
    kept: list[tuple[Finding, Finding]] = []
    for _, (old, new) in sorted(groups.items()):
        options = sorted(
            (not (_ports(a) & _ports(b)), abs(a.location.line - b.location.line), i, j)
            for i, a in enumerate(old) for j, b in enumerate(new))
        used_old: set[int] = set()
        used_new: set[int] = set()
        for elsewhere, _, i, j in options:
            if i in used_old or j in used_new:
                continue
            if elsewhere and _ports(old[i]) and _ports(new[j]) and max(len(old), len(new)) > 1:
                continue  # another link of the same system, not this one moved
            used_old.add(i)
            used_new.add(j)
            kept.append((old[i], new[j]))
        gone += [f for i, f in enumerate(old) if i not in used_old]
        introduced += [f for j, f in enumerate(new) if j not in used_new]
    return gone, introduced, kept


def compare_scans(store: EvidenceStore, baseline_id: str, rescan_id: str) -> dict[str, Any]:
    """Remediation -> re-test evidence: fixed / new / persisting / not re-checked.

    A baseline finding counts as fixed only if the re-scan read the same input file again and
    the finding is gone. If the file is missing from the re-scan, the finding is ``not_rechecked``:
    dropping a file is not a fix.
    """
    before, after = store.get_scan(baseline_id), store.get_scan(rescan_id)
    if before is None or after is None:
        raise KeyError(baseline_id if before is None else rescan_id)
    if baseline_id.split("-", 1)[0] != rescan_id.split("-", 1)[0]:
        raise ValueError("Hai scan khác loại, không so sánh được")
    if baseline_id == rescan_id:
        raise ValueError("Baseline và re-scan phải là hai scan khác nhau")
    base_files = {_basename(k) for k in store.get_scan_metadata(baseline_id)
                  .get("target_digests", {})}
    new_files = {_basename(k) for k in store.get_scan_metadata(rescan_id)
                 .get("target_digests", {})}
    gone, added, kept = _match(before[1], after[1])

    def brief(f: Finding) -> dict[str, Any]:
        component = f.evidence.get("component") or {}
        return {"finding_id": f.finding_id, "rule_id": f.rule_id, "severity": f.severity,
                "status": f.status, "location": f"{f.location.path}:{f.location.line}",
                "subject": component.get("purl") or f.evidence.get("subject"),
                "key": finding_key(f)}

    def rechecked(f: Finding) -> bool:
        files = f.evidence.get("files") or [f.location.path]
        return any(_basename(x) in new_files for x in files)

    fixed = [brief(f) for f in gone if rechecked(f)]
    not_rechecked = [brief(f) for f in gone if not rechecked(f)]
    introduced = [brief(f) for f in added]
    persisting = [{**brief(b), "baseline_finding_id": a.finding_id} for a, b in kept]
    shared = base_files & new_files
    warnings = []
    if base_files and new_files and not shared:
        warnings.append("Hai scan không có tệp đầu vào nào trùng tên: có thể không cùng dự án.")
    if not_rechecked:
        warnings.append(f"{len(not_rechecked)} finding biến mất vì tệp đầu vào không còn trong "
                        "re-scan; chưa được xác minh là đã sửa.")
    return {"baseline": baseline_id, "rescan": rescan_id,
            "summary": {"fixed": len(fixed), "new": len(introduced),
                        "persisting": len(persisting), "not_rechecked": len(not_rechecked)},
            "fixed": fixed, "new": introduced, "persisting": persisting,
            "not_rechecked": not_rechecked,
            "files": {"baseline_only": sorted(base_files - new_files),
                      "rescan_only": sorted(new_files - base_files), "shared": sorted(shared)},
            "warnings": warnings,
            "note": "Khớp theo rule + component/principal/file + reason; 'fixed' nghĩa là tệp "
                    "đầu vào được đọc lại và rule không còn xuất hiện, không phải chứng nhận an "
                    "toàn."}


GATE_RANK = {"PASS": 0, "CONDITIONAL": 1, "FAIL": 2}


def gate_exit_code(decision: str, fail_on: str) -> int:
    """CI contract: 1 when the advisory gate is at or above the threshold, else 0."""
    if fail_on not in GATE_RANK:
        raise ValueError(f"fail_on phải là {', '.join(GATE_RANK)}")
    return 1 if GATE_RANK.get(decision, 2) >= GATE_RANK[fail_on] else 0
