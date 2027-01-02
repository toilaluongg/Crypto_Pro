"""Alert volume of the hunting rules on the public flaws.cloud CloudTrail history.

    python scripts/evaluate_hunt_flaws.py flaws.duckdb --out docs/evidence/hunt-flaws.json

The input is a DuckDB copy of the log (table ``cloudtrail_logs``, columns named after the
CloudTrail fields in lower case). flaws.cloud is a deliberately vulnerable AWS account that the
public plays with. The log has no labels, so this counts what a person would have to read, per
rule and per principal; it does not say which alerts are wrong. The file is only read: rows are
turned into CloudTrail records and passed to the adapter the tool uses. Only events that the
adapter maps to an access, create or destroy operation are loaded, since no rule reads the others;
the first and last time of the whole log are kept so that the baseline is cut where the tool would
cut it. Needs ``pip install duckdb``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

import duckdb

from keynonce_guard.hunt.adapters import CLOUDTRAIL_OPS, OTHER, AuditEvent, _cloudtrail
from keynonce_guard.hunt.analytics import learn_baseline, run_analytics

COLUMNS = ("eventtime, eventsource, eventname, awsregion, sourceipaddress, useragent, errorcode, "
           "eventid, useridentity, requestparameters, responseelements, resources")


def record(row: dict) -> dict:
    identity = row["useridentity"] or {}
    session = (identity.get("sessioncontext") or {}).get("sessionissuer") or {}

    def load(text: str | None) -> dict:
        value = json.loads(text) if text else {}
        return value if isinstance(value, dict) else {}

    return {
        "eventTime": row["eventtime"].isoformat() + "Z", "eventSource": row["eventsource"],
        "eventName": row["eventname"], "awsRegion": row["awsregion"],
        "sourceIPAddress": row["sourceipaddress"], "userAgent": row["useragent"],
        "errorCode": row["errorcode"], "eventID": row["eventid"],
        "userIdentity": {
            "type": identity.get("type") or "", "arn": identity.get("arn"),
            "invokedBy": identity.get("invokedby"), "principalId": identity.get("principalid"),
            "sessionContext": {"sessionIssuer": {"arn": session.get("arn")}}},
        "requestParameters": load(row["requestparameters"]),
        "responseElements": load(row["responseelements"]),
        "resources": [{"ARN": r.get("ARN")} for r in row["resources"] or []],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("database", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    db = duckdb.connect(str(args.database), read_only=True)
    total, first, last = db.execute(
        "select count(*), min(eventtime), max(eventtime) from cloudtrail_logs").fetchone()
    wanted = " or ".join(f"(eventsource = '{s}' and eventname = '{n}')" for s, n in CLOUDTRAIL_OPS)
    cursor = db.execute(f"select {COLUMNS} from cloudtrail_logs where {wanted}")
    names = [d[0] for d in cursor.description]
    events = [_cloudtrail(record(dict(zip(names, row, strict=True))), "flaws", i)
              for i, row in enumerate(cursor.fetchall(), 1)]
    ends = [AuditEvent("cloudtrail", stamp.replace(tzinfo=events[0].timestamp.tzinfo), OTHER,
                       "range", "range", "unknown", "success", "", "other", "range", "flaws", 0)
            for stamp in (first, last)]
    events.sort(key=lambda e: e.timestamp)
    baseline = learn_baseline([*events, *ends])
    hits = run_analytics(events, baseline)
    judged = db.execute("select count(*) from cloudtrail_logs where eventtime >= ?",
                        [baseline.judged_from.replace(tzinfo=None)]).fetchone()[0]
    rows = []
    for hit in hits:
        agents = Counter(e.extra.get("user_agent", "")[:40] for e in hit.events)
        rows.append({
            "rule_id": hit.rule_id, "reasons": sorted(hit.reasons),
            # principals carry account numbers; a digest is enough to count them apart
            "principal": hashlib.sha256(hit.group.encode()).hexdigest()[:12],
            "principal_kind": hit.events[0].principal_type, "events": len(hit.events),
            "first_seen": min(e.timestamp for e in hit.events).isoformat(),
            "last_seen": max(e.timestamp for e in hit.events).isoformat(),
            "results": dict(Counter(e.result for e in hit.events)),
            "operations": dict(Counter(e.raw_operation for e in hit.events).most_common(5)),
            "user_agents": dict(agents.most_common(3)),
        })
    with args.database.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    report = {
        "dataset": {"name": "flaws.cloud CloudTrail", "sha256": digest, "events": total,
                    "first": first.isoformat(), "last": last.isoformat()},
        "method": {"events_a_rule_can_read": len(events),
                   "baseline": "learned from the first half of the time span",
                   "judged_from": baseline.judged_from.isoformat(),
                   "events_in_judged_half": judged,
                   "operations": dict(Counter(e.operation for e in events))},
        "alerts": {"total": len(hits),
                   "per_rule": dict(sorted(Counter(h.rule_id for h in hits).items())),
                   "principals_named": len({h.group for h in hits})},
        "hits": rows,
        "reading": ("The count of alerts says little about precision: only the events above could "
                    "raise one, and the log has no labels."),
    }
    args.out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("dataset", "method", "alerts")}, indent=1))


if __name__ == "__main__":
    main()
