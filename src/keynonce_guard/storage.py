from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from pydantic import ValidationError

from .models import EvidenceRecord, Finding, FindingStatus, ScanSummary

SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    file_count INTEGER NOT NULL,
    finding_count INTEGER NOT NULL,
    elapsed_ms INTEGER NOT NULL,
    analyzer_version TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(scan_id),
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    finding_id TEXT REFERENCES findings(finding_id),
    payload_json TEXT NOT NULL,
    record_digest TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS test_runs (
    test_run_id TEXT PRIMARY KEY,
    fixture_id TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS scan_metadata (
    scan_id TEXT PRIMARY KEY REFERENCES scans(scan_id),
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS assessments (
    assessment_id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS bundles (
    bundle_id TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS action_audit (
    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    scan_id TEXT,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ai_explanations (
    finding_id TEXT PRIMARY KEY REFERENCES findings(finding_id),
    payload_json TEXT NOT NULL,
    validated INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""


class EvidenceStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def save_scan(self, summary: ScanSummary, findings: list[Finding]) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO scans(scan_id,status,file_count,finding_count,elapsed_ms,analyzer_version) "
                "VALUES(?,?,?,?,?,?)",
                (
                    summary.scan_id,
                    summary.status,
                    summary.file_count,
                    summary.finding_count,
                    summary.elapsed_ms,
                    summary.analyzer_version,
                ),
            )
            for finding in findings:
                conn.execute(
                    "INSERT INTO findings(finding_id,scan_id,payload_json) VALUES(?,?,?)",
                    (finding.finding_id, finding.scan_id, finding.model_dump_json()),
                )

    def add_evidence(self, finding_id: str | None, record: EvidenceRecord) -> EvidenceRecord:
        if record.parent_digest is None:
            with self.connect() as conn:
                previous = conn.execute(
                    "SELECT record_digest FROM evidence WHERE run_id=? "
                    "ORDER BY created_at DESC, rowid DESC LIMIT 1",
                    (record.run_id,),
                ).fetchone()
            if previous:
                record.parent_digest = previous["record_digest"]
        record.record_digest = self.compute_record_digest(record)
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO evidence(evidence_id,run_id,finding_id,payload_json,record_digest) "
                "VALUES(?,?,?,?,?)",
                (
                    record.evidence_id,
                    record.run_id,
                    finding_id,
                    record.model_dump_json(),
                    record.record_digest,
                ),
            )
        return record

    @staticmethod
    def compute_record_digest(record: EvidenceRecord) -> str:
        payload = record.model_dump(mode="json", exclude={"record_digest"})
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        return "sha256:" + hashlib.sha256(encoded).hexdigest()

    def verify_evidence_integrity(self) -> dict[str, object]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT rowid,evidence_id,run_id,payload_json,record_digest FROM evidence "
                "ORDER BY run_id,created_at,rowid"
            ).fetchall()
        broken: list[dict[str, str]] = []
        previous_by_run: dict[str, str] = {}
        for row in rows:
            try:
                record = EvidenceRecord.model_validate_json(row["payload_json"])
                computed = self.compute_record_digest(record)
            except ValidationError as exc:
                broken.append({"evidence_id": row["evidence_id"], "reason": type(exc).__name__})
                continue
            if computed != row["record_digest"] or record.record_digest != row["record_digest"]:
                broken.append({"evidence_id": record.evidence_id, "reason": "digest_mismatch"})
            expected_parent = previous_by_run.get(record.run_id)
            if record.parent_digest != expected_parent:
                broken.append({"evidence_id": record.evidence_id, "reason": "chain_mismatch"})
            previous_by_run[record.run_id] = row["record_digest"]
        return {"valid": not broken, "checked_records": len(rows), "broken": broken}

    def get_scan(self, scan_id: str) -> tuple[ScanSummary, list[Finding]] | None:
        with self.connect() as conn:
            scan = conn.execute("SELECT * FROM scans WHERE scan_id=?", (scan_id,)).fetchone()
            if not scan:
                return None
            rows = conn.execute(
                "SELECT payload_json FROM findings WHERE scan_id=? ORDER BY created_at,finding_id",
                (scan_id,),
            ).fetchall()
        summary = ScanSummary(
            scan_id=scan["scan_id"],
            status=scan["status"],
            file_count=scan["file_count"],
            finding_count=scan["finding_count"],
            elapsed_ms=scan["elapsed_ms"],
            analyzer_version=scan["analyzer_version"],
        )
        return summary, [Finding.model_validate_json(row["payload_json"]) for row in rows]

    def save_scan_metadata(self, scan_id: str, metadata: dict) -> None:
        """Secret-free scan context (input kind, target digests, coverage stats)."""
        with self.connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO scan_metadata(scan_id,payload_json) VALUES (?,?)",
                (scan_id, json.dumps(metadata, sort_keys=True, default=str)),
            )

    def add_audit(self, action: str, target: str, decision: str, reason: str,
                  scan_id: str | None = None) -> None:
        """Append-only record of every active action (allowed or denied) the tool attempted."""
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO action_audit(scan_id,action,target,decision,reason) VALUES (?,?,?,?,?)",
                (scan_id, action[:40], target[:300], decision[:20], reason[:200]),
            )

    def list_audit(self, limit: int = 200) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT audit_id,created_at,scan_id,action,target,decision,reason "
                "FROM action_audit ORDER BY audit_id DESC LIMIT ?",
                (max(1, min(limit, 2000)),),
            ).fetchall()
        return [dict(row) for row in rows]

    def save_bundle(self, bundle_id: str, payload: dict) -> None:
        """Join view of a mixed upload: part scan ids, routing and the per-run table only."""
        with self.connect() as conn:
            conn.execute("INSERT INTO bundles(bundle_id,payload_json) VALUES (?,?)",
                         (bundle_id, json.dumps(payload, sort_keys=True, default=str)))

    def get_bundle(self, bundle_id: str) -> dict | None:
        with self.connect() as conn:
            row = conn.execute("SELECT payload_json,created_at FROM bundles WHERE bundle_id=?",
                               (bundle_id,)).fetchone()
        return {**json.loads(row[0]), "created_at": row[1]} if row else None

    def list_bundles(self, limit: int = 50) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute("SELECT bundle_id,payload_json,created_at FROM bundles "
                                "ORDER BY created_at DESC, rowid DESC LIMIT ?",
                                (max(1, min(limit, 500)),)).fetchall()
        out = []
        for bundle_id, payload, created in rows:
            data = json.loads(payload)
            out.append({"bundle_id": bundle_id, "created_at": created,
                        "decision": data.get("gate", {}).get("decision"),
                        "run_count": data.get("runs", {}).get("run_count"),
                        "parts": {k: v.get("scan_id") for k, v in data.get("parts", {}).items()}})
        return out

    def save_assessment(self, assessment_id: str, payload: dict) -> None:
        with self.connect() as conn:
            conn.execute("INSERT INTO assessments(assessment_id,payload_json) VALUES (?,?)",
                         (assessment_id, json.dumps(payload, sort_keys=True, default=str)))

    def get_assessment(self, assessment_id: str) -> dict | None:
        with self.connect() as conn:
            row = conn.execute("SELECT payload_json,created_at FROM assessments "
                               "WHERE assessment_id=?", (assessment_id,)).fetchone()
        return {**json.loads(row[0]), "created_at": row[1]} if row else None

    def list_assessments(self, limit: int = 50) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute("SELECT assessment_id,payload_json,created_at FROM assessments "
                                "ORDER BY created_at DESC, rowid DESC LIMIT ?",
                                (max(1, min(limit, 500)),)).fetchall()
        out = []
        for assessment_id, payload, created in rows:
            data = json.loads(payload)
            out.append({"assessment_id": assessment_id, "created_at": created,
                        "target": data.get("target"), "baseline_id": data.get("baseline_id")})
        return out

    def evidence_for_run(self, run_id: str) -> list[EvidenceRecord]:
        with self.connect() as conn:
            rows = conn.execute("SELECT payload_json FROM evidence WHERE run_id=? "
                                "ORDER BY created_at,rowid", (run_id,)).fetchall()
        return [EvidenceRecord.model_validate_json(row["payload_json"]) for row in rows]

    def get_scan_metadata(self, scan_id: str) -> dict:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM scan_metadata WHERE scan_id=?", (scan_id,)
            ).fetchone()
        return json.loads(row[0]) if row else {}

    def list_scans(self, limit: int = 50) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT scan_id,status,file_count,finding_count,analyzer_version,created_at "
                "FROM scans ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
        keys = ("scan_id", "status", "file_count", "finding_count", "analyzer_version",
                "created_at")
        return [dict(zip(keys, row, strict=True)) for row in rows]

    def ai_explanation(self, finding_id: str) -> dict | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT payload_json,validated FROM ai_explanations WHERE finding_id=?",
                (finding_id,),
            ).fetchone()
        return {"explanation": json.loads(row[0]), "validated": bool(row[1])} if row else None

    def get_finding(self, finding_id: str) -> Finding | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM findings WHERE finding_id=?", (finding_id,)
            ).fetchone()
        return Finding.model_validate_json(row["payload_json"]) if row else None

    def update_finding_status(self, finding_id: str, status: FindingStatus) -> Finding:
        finding = self.get_finding(finding_id)
        if finding is None:
            raise KeyError(finding_id)
        finding.status = status
        with self.connect() as conn:
            conn.execute(
                "UPDATE findings SET payload_json=? WHERE finding_id=?",
                (finding.model_dump_json(), finding_id),
            )
        return finding

    def evidence_for_finding(self, finding_id: str) -> list[EvidenceRecord]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM evidence WHERE finding_id=? ORDER BY created_at,evidence_id",
                (finding_id,),
            ).fetchall()
        return [EvidenceRecord.model_validate_json(row["payload_json"]) for row in rows]

    def save_ai_explanation(self, finding_id: str, payload_json: str, validated: bool) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO ai_explanations(finding_id,payload_json,validated) VALUES(?,?,?)",
                (finding_id, payload_json, 1 if validated else 0),
            )

    def save_test_run(self, test_run_id: str, fixture_id: str, status: str, payload: dict) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO test_runs(test_run_id,fixture_id,status,payload_json) VALUES(?,?,?,?)",
                (test_run_id, fixture_id, status, json.dumps(payload, sort_keys=True)),
            )
