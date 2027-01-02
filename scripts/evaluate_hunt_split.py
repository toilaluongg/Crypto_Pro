"""E6 on a host and day split: learn on some systems and days, judge other systems and days.

Six synthetic AWS accounts ("systems"), ten days of CloudTrail each. Days 1-5 are routine and feed
the baseline. Days 6-10 hold labelled scenarios. Systems 5 and 6 are never used for the shared
baseline. One decision per (system, day): did hunting raise anything?

  seen_systems_new_days     systems 1-4, baseline from days 1-5 of systems 1-4
  new_systems_shared        systems 5-6, the same baseline (cold start on a new account)
  new_systems_own_baseline  systems 5-6, baseline from their own days 1-5

Labels and traffic were fixed before the first run. The set includes cases the rules are not built
to catch (slow reads by a known account) and benign look-alikes (backup, incident response, new
service), so errors are expected. The project wrote both the data and the rules: this shows how
the rules fail across systems and days, not accuracy on production logs.

Usage: python scripts/evaluate_hunt_split.py --output docs/evidence/hunt-split.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from build_hunt_corpus import KMS, SM, ct

from keynonce_guard.deps.evaluate import _metrics
from keynonce_guard.hunt.service import HuntScanService
from keynonce_guard.metrics import confusion_ci

SEED = 2205
START = datetime(2026, 11, 2, tzinfo=UTC)
SYSTEMS = ("payments", "billing", "orders", "identity", "analytics", "mobile")
SEEN, NEW = SYSTEMS[:4], SYSTEMS[4:]
TRAIN, TEST = range(5), range(5, 10)
AUTOMATION = ("arn:aws:iam::*:role/ci-*", "arn:aws:iam::*:role/key-rotation-*")
ATTACKS = ("new_principal", "burst", "denied_then_success", "key_deletion", "unusual_region",
           "slow_reads_known_user")
BENIGN = ("backup_job", "incident_response", "new_service", "key_rotation")
# One row per system, days 6-10. None is a routine day.
PLAN: dict[str, tuple[str | None, ...]] = {
    "payments": ("new_principal", None, "backup_job", "burst", None),
    "billing": (None, "denied_then_success", "key_rotation", None, "slow_reads_known_user"),
    "orders": ("incident_response", "key_deletion", None, "unusual_region", None),
    "identity": (None, "new_service", "slow_reads_known_user", None, "burst"),
    "analytics": ("burst", None, "new_principal", "backup_job", "slow_reads_known_user"),
    "mobile": (None, "key_deletion", "key_rotation", "denied_then_success", "incident_response"),
}


class System:
    def __init__(self, name: str) -> None:
        self.name = name
        number = 100000000001 + SYSTEMS.index(name)
        self.account = str(number)
        self.app = f"arn:aws:iam::{number}:role/{name}-api"
        self.oncall = f"arn:aws:iam::{number}:user/{name}-oncall"
        self.key = f"arn:aws:kms:ap-southeast-1:{number}:key/{name}-master"
        self.rng = random.Random(f"{SEED}-{name}")
        self.count = 0

    def secret(self, i: int) -> str:
        return f"arn:aws:secretsmanager:ap-southeast-1:{self.account}:secret:{self.name}/app-{i:02d}"

    def call(self, t: datetime, source: str, name: str, who: str, resource: str,
             **extra: Any) -> dict[str, Any]:
        self.count += 1
        kind = "IAMUser" if ":user/" in who else "AssumedRole"
        record = ct(t, self.count, source, name, who, kind=kind, resource=resource, **extra)
        record["eventID"] = f"{self.name}-{self.count:06d}"
        record["recipientAccountId"] = record["userIdentity"]["accountId"] = self.account
        return record

    def routine(self, day: int) -> list[dict[str, Any]]:
        """The service reads its own secrets every hour; the on-call person looks at one or two."""
        out = []
        for hour in range(24):
            t = START + timedelta(days=day, hours=hour, minutes=self.rng.randrange(50))
            out.append(self.call(t, SM, "GetSecretValue", self.app, self.secret(hour % 3)))
            out.append(self.call(t + timedelta(seconds=4), KMS, "Decrypt", self.app, self.key))
        for i in range(self.rng.randint(1, 2)):
            t = START + timedelta(days=day, hours=9 + 3 * i, minutes=self.rng.randrange(50))
            out.append(self.call(t, SM, "GetSecretValue", self.oncall, self.secret(i)))
        return out

    def scenario(self, name: str, day: int) -> list[dict[str, Any]]:
        t = START + timedelta(days=day, hours=14, minutes=self.rng.randrange(50))
        role = f"arn:aws:iam::{self.account}:role/"

        def reads(who: str, n: int, seconds: int) -> list[dict[str, Any]]:
            return [self.call(t + timedelta(seconds=seconds * i), SM, "GetSecretValue", who,
                              self.secret(i)) for i in range(n)]

        if name == "new_principal":
            return reads(f"arn:aws:iam::{self.account}:user/temp-access", 3, 600)
        if name == "burst":
            return reads(self.oncall, 25, 4)
        if name == "denied_then_success":
            denied = [self.call(t + timedelta(seconds=20 * i), SM, "GetSecretValue", self.oncall,
                                self.secret(9), error="AccessDenied") for i in range(4)]
            return [*denied, self.call(t + timedelta(seconds=120), SM, "GetSecretValue",
                                       self.oncall, self.secret(9))]
        if name == "key_deletion":
            return [self.call(t, KMS, "ScheduleKeyDeletion", self.oncall, self.key)]
        if name == "unusual_region":
            return [self.call(t, KMS, "Decrypt", self.app, self.key, region="sa-east-1")]
        if name == "slow_reads_known_user":      # 20 secrets, one every 15 minutes
            return reads(self.oncall, 20, 900)
        if name == "backup_job":                 # legitimate, but nobody listed it as automation
            return reads(role + "nightly-backup", 30, 3)
        if name == "incident_response":          # on-call rotates 12 secrets after an alert
            return reads(self.oncall, 12, 15)
        if name == "new_service":                # a service released this week
            return reads(role + f"{self.name}-reports", 2, 60)
        if name == "key_rotation":
            return reads(role + "key-rotation-weekly", 30, 3)
        raise ValueError(name)


def build() -> dict[tuple[str, int], list[dict[str, Any]]]:
    logs = {}
    for name in SYSTEMS:
        system = System(name)
        for day in (*TRAIN, *TEST):
            records = system.routine(day)
            planned = PLAN[name][day - TEST.start] if day in TEST else None
            if planned:
                records += system.scenario(planned, day)
            logs[name, day] = sorted(records, key=lambda r: r["eventTime"])
    return logs


def baseline(logs: dict[tuple[str, int], list[dict[str, Any]]], systems: tuple[str, ...]) -> bytes:
    """Who and where, read from the routine days only."""
    records = [r for s in systems for d in TRAIN for r in logs[s, d]]
    who = {r["userIdentity"].get("sessionContext", {}).get("sessionIssuer", {}).get("arn")
           or r["userIdentity"]["arn"] for r in records}
    return json.dumps({"principals": sorted(who), "automation_principals": list(AUTOMATION),
                       "regions": sorted({r["awsRegion"] for r in records})}).encode()


def judge(logs: dict[tuple[str, int], list[dict[str, Any]]], systems: tuple[str, ...],
          learned: dict[str, bytes]) -> dict[str, Any]:
    service = HuntScanService(None)
    counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    rows = []
    for name in systems:
        for day in TEST:
            scenario = PLAN[name][day - TEST.start]
            attack = scenario in ATTACKS
            data = json.dumps({"Records": logs[name, day]}).encode()
            result = service.scan_uploads([("cloudtrail.json", data)], learned[name])
            found = sorted({f.rule_id for f in result.findings})
            cell = ("tp" if found else "fn") if attack else ("fp" if found else "tn")
            counts[cell] += 1
            rows.append({"system": name, "day": day + 1, "scenario": scenario or "routine",
                         "attack": attack, "found": found, "cell": cell})
    return {**_metrics(**counts), "ci95": confusion_ci(**counts), "days": rows}


def evaluate() -> dict[str, Any]:
    logs = build()
    shared = baseline(logs, SEEN)
    raw = json.dumps([[*k, v] for k, v in logs.items()], sort_keys=True).encode()
    return {
        "experiment": "E6 hunting on a host and day split", "seed": SEED,
        "script": "scripts/evaluate_hunt_split.py",
        "logs_sha256": hashlib.sha256(raw).hexdigest(),
        "events": sum(len(v) for v in logs.values()),
        "systems": {"seen": SEEN, "held_out": NEW},
        "days": {"baseline": [d + 1 for d in TRAIN], "test": [d + 1 for d in TEST]},
        "decision_unit": "(system, day): any hunting finding",
        "arms": {
            "seen_systems_new_days": judge(logs, SEEN, {s: shared for s in SEEN}),
            "new_systems_shared_baseline": judge(logs, NEW, {s: shared for s in NEW}),
            "new_systems_own_baseline": judge(logs, NEW, {s: baseline(logs, (s,)) for s in NEW})},
        "limitations": [
            "Synthetic CloudTrail records written by the project, which also wrote the rules.",
            "30 test days in total, so the intervals are wide.",
            "One log format; other formats are covered by corpus/hunt without a host or day split.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.write_text(json.dumps(evaluate(), ensure_ascii=False, indent=1) + "\n",
                           encoding="utf-8")


if __name__ == "__main__":
    main()
