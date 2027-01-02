"""Key lifecycle metadata: owner, purpose, activation, expiry, rotation and revocation.

Input is metadata exported from the key manager, never key material:
- AWS KMS: `describe-key` output, optionally merged with `get-key-rotation-status` and tags.
- GCP Cloud KMS: `gcloud kms keys list --format=json`.
- Azure Key Vault: `az keyvault key list|show` (+ optional `rotationPolicy`).
- OpenStack Barbican: `GET /v1/secrets` (symmetric and private keys; other secrets are skipped).
- Native inventory (YAML/JSON) with `keys: [...]`, for keys kept outside a cloud KMS.

Every check is a deterministic comparison of exported dates and flags against a written policy.
A finding means the export shows a lifecycle gap; whether the key is still used is out of scope.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import yaml

from .archives import UploadRejected
from .config import Settings
from .config_scan import _expand
from .models import (
    Confidence,
    EvidenceRecord,
    Finding,
    FindingStatus,
    Location,
    ScanSummary,
    Severity,
)
from .rules import RULES
from .storage import EvidenceStore

TOOL_ID = "key-lifecycle-analyzer"
VERSION = "0.1.0"
SCOPE = "declared_in_supplied_key_inventory_only"
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_KEYS = 5000


@dataclass(frozen=True)
class Policy:
    max_rotation_days: int = 365
    rotation_grace_days: int = 7
    require_owner: bool = True

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


HIGH_REASONS = {"expired_but_enabled", "revoked_but_enabled"}
REASON_TEXT = {
    "missing_owner": "Không có owner (tag/label/trường owner).",
    "missing_purpose": "Không khai báo purpose/key usage.",
    "multi_purpose": "Một khóa dùng cho nhiều mục đích (vd. vừa mã hóa vừa ký).",
    "no_rotation_or_expiry": "Khóa đang hoạt động không bật rotation và không có hạn dùng.",
    "rotation_period_exceeds_policy": "Chu kỳ rotation dài hơn chính sách.",
    "rotation_overdue": "Đã quá thời điểm rotation dự kiến.",
    "expired_but_enabled": "Đã hết hạn nhưng vẫn enabled.",
    "revoked_but_enabled": "Đã thu hồi/bị lộ nhưng vẫn enabled.",
}


class KeyInventoryRejected(UploadRejected):
    pass


@dataclass
class KeyRecord:
    key_id: str
    source: str
    entry: int
    provider_managed: bool = False
    owner: str | None = None
    purposes: list[str] = field(default_factory=list)
    algorithm: str | None = None
    state: str = "unknown"  # active | disabled | pending_deletion | destroyed | revoked
    created: datetime | None = None
    activation: datetime | None = None
    expires: datetime | None = None
    rotation_enabled: bool | None = None
    rotation_period_days: float | None = None
    last_rotated: datetime | None = None
    next_rotation: datetime | None = None
    revoked_reason: str | None = None

    def facts(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for name, value in self.__dict__.items():
            if isinstance(value, datetime):
                out[name] = value.isoformat()
            elif value not in (None, [], ""):
                out[name] = value
        return out


# ------------------------------------------------------------------ parsing helpers
def _date(value: Any) -> datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, int | float):
        return datetime.fromtimestamp(float(value), UTC)
    text = str(value).strip()
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


ISO_DURATION = re.compile(r"^P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)W)?(?:(\d+)D)?$", re.IGNORECASE)


def _days(value: Any) -> float | None:
    """365 | "7776000s" (GCP) | "P90D"/"P1Y" (Azure)."""
    if value in (None, ""):
        return None
    if isinstance(value, int | float):
        return float(value)
    text = str(value).strip()
    if text.endswith("s") and text[:-1].replace(".", "", 1).isdigit():
        return float(text[:-1]) / 86400
    match = ISO_DURATION.match(text)
    if match and any(match.groups()):
        years, months, weeks, days = (int(g or 0) for g in match.groups())
        return years * 365 + months * 30 + weeks * 7 + days
    try:
        return float(text)
    except ValueError:
        return None


def _owner(tags: Any) -> str | None:
    if isinstance(tags, list):  # AWS [{"TagKey": .., "TagValue": ..}]
        tags = {str(t.get("TagKey", "")): t.get("TagValue") for t in tags if isinstance(t, dict)}
    if not isinstance(tags, dict):
        return None
    for key, value in tags.items():
        if str(key).lower() in {"owner", "owner_team", "team", "contact"} and value:
            return str(value)[:120]
    return None


def _purposes(raw: Any) -> list[str]:
    items = raw if isinstance(raw, list) else [raw] if raw else []
    mapped: set[str] = set()
    for item in items:
        text = str(item).lower()
        if any(t in text for t in ("encrypt", "decrypt", "wrap", "unwrap")):
            mapped.add("encrypt")
        if any(t in text for t in ("sign", "verify")) and "mac" not in text:
            mapped.add("sign")
        if "mac" in text:
            mapped.add("mac")
        if "agree" in text or "derive" in text:
            mapped.add("key_agreement")
    return sorted(mapped)


def _check_no_material(obj: Any, path: str) -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            lowered = str(key).lower()
            if lowered in {"plaintext", "privatekey", "private_key", "keymaterial",
                           "key_material"} or (lowered == "d" and isinstance(value, str)):
                raise KeyInventoryRejected(
                    f"{path}: chứa trường giống key material ('{key}'); chỉ gửi metadata")
            _check_no_material(value, path)
    elif isinstance(obj, list):
        for item in obj:
            _check_no_material(item, path)


# ------------------------------------------------------------------ adapters
def _aws(entry: dict, path: str, index: int) -> KeyRecord:
    meta = entry["KeyMetadata"]
    state = {"enabled": "active", "disabled": "disabled", "pendingdeletion": "pending_deletion",
             "pendingreplicadeletion": "pending_deletion"}.get(
        str(meta.get("KeyState", "")).lower(), "unknown")
    return KeyRecord(
        key_id=str(meta.get("Arn") or meta.get("KeyId")), source="aws-kms", entry=index,
        provider_managed=meta.get("KeyManager") == "AWS",
        owner=_owner(entry.get("Tags")), purposes=_purposes(meta.get("KeyUsage")),
        algorithm=meta.get("KeySpec") or meta.get("CustomerMasterKeySpec"), state=state,
        created=_date(meta.get("CreationDate")), expires=_date(meta.get("ValidTo")),
        rotation_enabled=entry.get("KeyRotationEnabled"),
        rotation_period_days=_days(entry.get("RotationPeriodInDays")),
        next_rotation=_date(entry.get("NextRotationDate")))


def _gcp(entry: dict, path: str, index: int) -> KeyRecord:
    primary = entry.get("primary") or {}
    state = {"enabled": "active", "disabled": "disabled", "destroyed": "destroyed",
             "destroy_scheduled": "pending_deletion"}.get(str(primary.get("state", "")).lower(),
                                                          "unknown")
    period = _days(entry.get("rotationPeriod"))
    return KeyRecord(
        key_id=str(entry["name"]), source="gcp-kms", entry=index,
        owner=_owner(entry.get("labels")), purposes=_purposes(entry.get("purpose")),
        algorithm=primary.get("algorithm") or (entry.get("versionTemplate") or {}).get(
            "algorithm"), state=state, created=_date(entry.get("createTime")),
        rotation_enabled=period is not None or bool(entry.get("nextRotationTime")),
        rotation_period_days=period, last_rotated=_date(primary.get("createTime")),
        next_rotation=_date(entry.get("nextRotationTime")))


def _azure(entry: dict, path: str, index: int) -> KeyRecord:
    attrs = entry.get("attributes") or {}
    key = entry.get("key") or {}
    kid = entry.get("kid") or key.get("kid") or entry.get("name")
    policy = entry.get("rotationPolicy") or {}
    period = None
    for action in policy.get("lifetimeActions") or []:
        if str((action.get("action") or {}).get("type", "")).lower() == "rotate":
            trigger = action.get("trigger") or {}
            period = _days(trigger.get("timeAfterCreate"))
    tags = entry.get("tags") or {}
    revoked = str(tags.get("revoked") or tags.get("compromised") or "").lower() in {
        "true", "yes", "1"}
    return KeyRecord(
        key_id=str(kid), source="azure-keyvault", entry=index,
        provider_managed=bool(entry.get("managed")), owner=_owner(tags),
        purposes=_purposes(key.get("keyOps") or entry.get("keyOps")),
        algorithm=key.get("kty") or entry.get("kty"),
        state="revoked" if revoked else ("active" if attrs.get("enabled", True) else "disabled"),
        created=_date(attrs.get("created")), activation=_date(attrs.get("notBefore")),
        expires=_date(attrs.get("expires")),
        rotation_enabled=(period is not None) if policy else None,
        rotation_period_days=period, last_rotated=_date(attrs.get("updated")) if policy else None,
        revoked_reason=tags.get("revocation_reason"))


def _barbican(entry: dict, path: str, index: int) -> KeyRecord:
    """Barbican keeps no owner or purpose. The account that created the key stands for the owner; a
    cipher mode means encryption, and without one the purpose is marked as not recorded."""
    return KeyRecord(
        key_id=str(entry["secret_ref"]), source="openstack-barbican", entry=index,
        owner=str(entry["creator_id"])[:120] if entry.get("creator_id") else None,
        purposes=["encrypt"] if entry.get("mode") else ["not_recorded_by_barbican"],
        algorithm=entry.get("algorithm"),
        state="active" if entry.get("status") == "ACTIVE" else "unknown",
        created=_date(entry.get("created")), expires=_date(entry.get("expiration")))


def _native(entry: dict, path: str, index: int) -> KeyRecord:
    rotation = entry.get("rotation") or {}
    revocation = entry.get("revocation") or {}
    state = str(entry.get("state", "active")).lower()
    if revocation.get("revoked_at") or state in {"revoked", "compromised"}:
        enabled = state in {"active", "enabled"} or entry.get("enabled") is True
        state = "revoked_enabled" if enabled else "revoked"
    elif state == "enabled":
        state = "active"
    return KeyRecord(
        key_id=str(entry["key_id"]), source="native-inventory", entry=index,
        owner=str(entry["owner"])[:120] if entry.get("owner") else None,
        purposes=_purposes(entry.get("purpose") or entry.get("usages")),
        algorithm=entry.get("algorithm"), state=state, created=_date(entry.get("created")),
        activation=_date(entry.get("activation")), expires=_date(entry.get("expires")),
        rotation_enabled=rotation.get("enabled"),
        rotation_period_days=_days(rotation.get("period_days")),
        last_rotated=_date(rotation.get("last_rotated")),
        next_rotation=_date(rotation.get("next_rotation")),
        revoked_reason=revocation.get("reason"))


def _entries(data: Any) -> list[dict]:
    if isinstance(data, list):
        return [e for e in data if isinstance(e, dict)]
    if isinstance(data, dict):
        if isinstance(data.get("keys"), list):
            return [e for e in data["keys"] if isinstance(e, dict)]
        if isinstance(data.get("secrets"), list):  # Barbican
            return [e for e in data["secrets"] if isinstance(e, dict)]
        if isinstance(data.get("value"), list):  # Azure REST list
            return [e for e in data["value"] if isinstance(e, dict)]
        return [data]
    return []


def _adapter(entry: dict):
    if isinstance(entry.get("KeyMetadata"), dict):
        return _aws
    if "/cryptoKeys/" in str(entry.get("name", "")):
        return _gcp
    if ".vault.azure.net/keys/" in str(entry.get("kid") or (entry.get("key") or {}).get("kid")
                                       or ""):
        return _azure
    if "/secrets/" in str(entry.get("secret_ref")) \
            and entry.get("secret_type") in ("symmetric", "private"):
        return _barbican
    if entry.get("key_id"):
        return _native
    return None


def parse_inventory(path: str, data: bytes) -> list[KeyRecord]:
    """Return the key records in one export file; [] when the file is not a key inventory."""
    if len(data) > MAX_FILE_BYTES:
        raise KeyInventoryRejected(f"{path}: vượt {MAX_FILE_BYTES // 1024 // 1024} MiB")
    text = data.decode("utf-8", "replace")
    try:
        parsed = (yaml.safe_load(text) if path.lower().endswith((".yaml", ".yml"))
                  else json.loads(text))
    except (yaml.YAMLError, json.JSONDecodeError):
        return []
    entries = _entries(parsed)
    records: list[KeyRecord] = []
    for index, entry in enumerate(entries[:MAX_KEYS], start=1):
        adapter = _adapter(entry)
        if adapter is None:
            continue
        _check_no_material(entry, path)
        records.append(adapter(entry, path, index))
    return records


# ------------------------------------------------------------------ checks
def evaluate(record: KeyRecord, now: datetime, policy: Policy) -> list[str]:
    reasons: list[str] = []
    live = record.state in {"active", "revoked_enabled", "unknown"}
    if record.state == "revoked_enabled":
        reasons.append("revoked_but_enabled")
    if record.provider_managed:
        return reasons  # the provider owns rotation and ownership of its managed keys
    if policy.require_owner and not record.owner:
        reasons.append("missing_owner")
    if record.source == "native-inventory" and not record.purposes:
        reasons.append("missing_purpose")
    if "encrypt" in record.purposes and "sign" in record.purposes:
        reasons.append("multi_purpose")
    if not live:
        return reasons
    if record.expires and record.expires < now:
        reasons.append("expired_but_enabled")
    if record.rotation_enabled is not True and record.expires is None:
        reasons.append("no_rotation_or_expiry")
    period = record.rotation_period_days
    if record.rotation_enabled and period and period > policy.max_rotation_days:
        reasons.append("rotation_period_exceeds_policy")
    grace = timedelta(days=policy.rotation_grace_days)
    due = record.next_rotation
    if due is None and record.rotation_enabled and period:
        base = record.last_rotated or record.created
        due = base + timedelta(days=period) if base else None
    if record.rotation_enabled and due and due + grace < now:
        reasons.append("rotation_overdue")
    return reasons


@dataclass(frozen=True)
class KeyScanResult:
    summary: ScanSummary
    findings: list[Finding]
    inventory: dict[str, Any]


class KeyLifecycleService:
    def __init__(self, settings: Settings, store: EvidenceStore | None,
                 policy: Policy | None = None, now: datetime | None = None) -> None:
        self.settings = settings
        self.store = store
        self.policy = policy or Policy()
        self.now = now

    def scan_uploads(self, items: list[tuple[str, bytes]]) -> KeyScanResult:
        started = time.perf_counter()
        now = self.now or datetime.now(UTC)
        scan_id = f"KL-{uuid4().hex[:12]}"
        files = _expand(items)
        digests: dict[str, str] = {}
        recognized: dict[str, str] = {}
        records: list[tuple[str, KeyRecord]] = []
        for path, data in files:
            digests[path] = "sha256:" + hashlib.sha256(data).hexdigest()
            found = parse_inventory(path, data)
            recognized[path] = (f"{found[0].source} ({len(found)} khóa)" if found
                                else "not recognized")
            records.extend((path, r) for r in found)
        if not records:
            raise KeyInventoryRejected("Không nhận dạng được khóa nào (AWS KMS, GCP KMS, Azure "
                                       "Key Vault hoặc inventory có 'keys')")
        findings: list[Finding] = []
        states: dict[str, int] = {}
        reason_counts: dict[str, int] = {}
        rule = RULES["K06.1"]
        for path, record in records:
            states[record.state] = states.get(record.state, 0) + 1
            reasons = evaluate(record, now, self.policy)
            for reason in reasons:
                reason_counts[reason] = reason_counts.get(reason, 0) + 1
            if not reasons:
                continue
            findings.append(Finding(
                scan_id=scan_id, rule_id="K06.1", category=rule.category, cwe_id=rule.cwe_id,
                severity=Severity.HIGH if HIGH_REASONS & set(reasons) else rule.severity,
                confidence=Confidence.HIGH, status=FindingStatus.NEEDS_REVIEW,
                location=Location(path=path, line=record.entry, column=0),
                evidence={"reason_codes": reasons, "evidence_scope": SCOPE,
                          "occurrence_count": 1, "files": [path],
                          "key": record.facts(),
                          "explanations": [REASON_TEXT[r] for r in reasons],
                          "policy": self.policy.as_dict(), "evaluated_at": now.isoformat(),
                          "next_step": "Đối chiếu với owner khóa; rotate/disable/đặt hạn rồi xuất "
                                       "lại inventory và quét lại."},
                recommendation=rule.recommendation))
        inventory = {"key_count": len(records), "states": states,
                     "sources": sorted({r.source for _, r in records}),
                     "reason_counts": reason_counts, "recognized": recognized,
                     "policy": self.policy.as_dict(), "evaluated_at": now.isoformat(),
                     "provider_managed": sum(1 for _, r in records if r.provider_managed)}
        summary = ScanSummary(scan_id=scan_id, status="completed", file_count=len(files),
                              finding_count=len(findings),
                              elapsed_ms=int((time.perf_counter() - started) * 1000),
                              analyzer_version=f"keys-{VERSION}")
        if self.store is not None:
            bundle = "sha256:" + hashlib.sha256("\n".join(
                f"{k}={v}" for k, v in sorted(digests.items())).encode()).hexdigest()
            self.store.save_scan(summary, findings)
            self.store.save_scan_metadata(scan_id, {
                "kind": "keys", "tool_id": TOOL_ID, "target_digests": digests,
                "bundle_digest": bundle, "keys": inventory})
            for finding in findings:
                self.store.add_evidence(finding.finding_id, EvidenceRecord(
                    run_id=scan_id, target_digest=bundle, tool_id=TOOL_ID, tool_version=VERSION,
                    rule_id="K06.1", observed=finding.evidence))
        return KeyScanResult(summary, findings, inventory)
