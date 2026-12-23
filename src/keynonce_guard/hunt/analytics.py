"""Deterministic hunting analytics over normalised audit events.

Every analytic is a hypothesis generator: findings are ``needs_review`` and say which events
matched, never that a compromise happened. Behaviour-based analytics compare against a baseline
that is either supplied (``baseline.yaml``) or learned from the first half of the log's time span;
in the learned case only events after that training window are judged.
"""

from __future__ import annotations

import fnmatch
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import yaml

from .adapters import (
    DENIED,
    KEY_DESTROY,
    KEY_USE,
    KEYFILE_READ,
    KEYFILE_WRITE,
    SECRET_READ,
    SUCCESS,
    AuditEvent,
)

ACCESS = {SECRET_READ, KEY_USE}
DEFAULT_KEY_PROCESSES = {"nginx", "sshd", "apache2", "httpd", "haproxy", "envoy", "postgres",
                         "mysqld", "java", "caddy", "traefik", "openvpn", "strongswan", "charon",
                         "lsass.exe", "svchost.exe"}


class BaselineError(ValueError):
    pass


@dataclass
class Baseline:
    principals: set[str] = field(default_factory=set)
    automation: list[str] = field(default_factory=list)
    regions: set[str] = field(default_factory=set)
    key_file_processes: set[str] = field(default_factory=lambda: set(DEFAULT_KEY_PROCESSES))
    burst_threshold: int = 10
    burst_window_seconds: int = 300
    denied_threshold: int = 3
    denied_window_seconds: int = 600
    source: str = "file"
    judged_from: datetime | None = None   # learned baselines judge only events after this

    def is_automation(self, event: AuditEvent) -> bool:
        return event.principal_type == "automation" or any(
            fnmatch.fnmatchcase(event.principal, pattern) for pattern in self.automation)

    def public(self) -> dict[str, Any]:
        return {"source": self.source, "principals": len(self.principals),
                "automation_patterns": self.automation[:20], "regions": sorted(self.regions),
                "key_file_processes": sorted(self.key_file_processes),
                "burst_threshold": self.burst_threshold,
                "burst_window_seconds": self.burst_window_seconds,
                "denied_threshold": self.denied_threshold,
                "denied_window_seconds": self.denied_window_seconds,
                "judged_from": self.judged_from.isoformat() if self.judged_from else None}


def _strings(value: object, name: str, limit: int = 5000) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise BaselineError(f"baseline.{name} must be a list of strings")
    return value[:limit]


def _bounded(doc: dict, name: str, default: int, low: int, high: int) -> int:
    value = doc.get(name, default)
    if not isinstance(value, int) or not low <= value <= high:
        raise BaselineError(f"baseline.{name} must be an integer in [{low}, {high}]")
    return value


def parse_baseline(data: bytes) -> Baseline:
    """YAML/JSON baseline written by the operator (known principals, automation, regions)."""
    if len(data) > 1024 * 1024:
        raise BaselineError("baseline exceeds 1 MiB")
    try:
        doc = yaml.safe_load(data.decode("utf-8")) or {}
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise BaselineError("baseline must be UTF-8 YAML or JSON") from exc
    if not isinstance(doc, dict):
        raise BaselineError("baseline must be a mapping")
    processes = _strings(doc.get("key_file_processes"), "key_file_processes")
    return Baseline(
        principals=set(_strings(doc.get("principals"), "principals")),
        automation=_strings(doc.get("automation_principals"), "automation_principals", 500),
        regions=set(_strings(doc.get("regions"), "regions")),
        key_file_processes=set(processes) if processes else set(DEFAULT_KEY_PROCESSES),
        burst_threshold=_bounded(doc, "burst_threshold", 10, 2, 10_000),
        burst_window_seconds=_bounded(doc, "burst_window_seconds", 300, 10, 86_400),
        denied_threshold=_bounded(doc, "denied_threshold", 3, 1, 1000),
        denied_window_seconds=_bounded(doc, "denied_window_seconds", 600, 10, 86_400),
        source="file",
    )


def learn_baseline(events: list[AuditEvent], template: Baseline | None = None) -> Baseline:
    """Learn principals/regions/processes from the first half of the time span."""
    base = template or Baseline()
    if not events:
        return Baseline(automation=base.automation, source="learned")
    start = min(e.timestamp for e in events)
    end = max(e.timestamp for e in events)
    cut = start + (end - start) / 2
    training = [e for e in events if e.timestamp < cut]
    return Baseline(
        principals={e.principal for e in training if e.operation in ACCESS
                    and e.result == SUCCESS},
        automation=base.automation,
        regions={e.region for e in training if e.region and e.operation in ACCESS},
        key_file_processes=set(base.key_file_processes) | {
            e.process for e in training if e.operation in (KEYFILE_READ, KEYFILE_WRITE)
            and e.process},
        burst_threshold=base.burst_threshold,
        burst_window_seconds=base.burst_window_seconds,
        denied_threshold=base.denied_threshold,
        denied_window_seconds=base.denied_window_seconds,
        source="learned",
        judged_from=cut,
    )


@dataclass
class Hit:
    rule_id: str
    reasons: set[str]
    events: list[AuditEvent]
    group: str
    detail: dict[str, Any] = field(default_factory=dict)


def _judged(events: list[AuditEvent], baseline: Baseline) -> list[AuditEvent]:
    if baseline.judged_from is None:
        return events
    return [e for e in events if e.timestamp >= baseline.judged_from]


def outside_baseline(events: list[AuditEvent], baseline: Baseline) -> list[Hit]:
    """KN021: secret/key use by a principal or from a region absent from the baseline."""
    grouped: dict[str, Hit] = {}
    for event in _judged(events, baseline):
        if event.operation not in ACCESS or event.result != SUCCESS or \
                baseline.is_automation(event):
            continue
        reasons = set()
        if event.principal not in baseline.principals:
            reasons.add("PRINCIPAL_NOT_IN_BASELINE")
        if baseline.regions and event.region and event.region not in baseline.regions:
            reasons.add("REGION_NOT_IN_BASELINE")
        if not reasons:
            continue
        hit = grouped.setdefault(event.principal, Hit("KN021", set(), [], event.principal))
        hit.reasons |= reasons
        hit.events.append(event)
    return list(grouped.values())


def retrieval_burst(events: list[AuditEvent], baseline: Baseline) -> list[Hit]:
    """KN022: one principal touches many distinct secrets/keys within a short window."""
    window = timedelta(seconds=baseline.burst_window_seconds)
    by_principal: dict[str, list[AuditEvent]] = defaultdict(list)
    for event in events:
        if event.operation in ACCESS and event.result == SUCCESS and \
                not baseline.is_automation(event):
            by_principal[event.principal].append(event)
    hits = []
    for principal, items in by_principal.items():
        items.sort(key=lambda e: e.timestamp)
        best: tuple[int, int, int] = (0, 0, 0)
        start = 0
        for end in range(len(items)):
            while items[end].timestamp - items[start].timestamp > window:
                start += 1
            distinct = len({r for e in items[start:end + 1] for r in e.resources})
            if distinct > best[0]:
                best = (distinct, start, end)
        if best[0] >= baseline.burst_threshold:
            hit_events = items[best[1]:best[2] + 1]
            hits.append(Hit("KN022", {"DISTINCT_SECRETS_IN_WINDOW_ABOVE_THRESHOLD"}, hit_events,
                            principal, {"distinct_resources": best[0],
                                        "window_seconds": baseline.burst_window_seconds,
                                        "threshold": baseline.burst_threshold}))
    return hits


def denied_then_success(events: list[AuditEvent], baseline: Baseline) -> list[Hit]:
    """KN023: repeated access-denied on secrets/keys followed by a success."""
    window = timedelta(seconds=baseline.denied_window_seconds)
    by_principal: dict[str, list[AuditEvent]] = defaultdict(list)
    for event in events:
        if event.operation in (*ACCESS, KEY_DESTROY):
            by_principal[event.principal].append(event)
    hits = []
    for principal, items in by_principal.items():
        items.sort(key=lambda e: e.timestamp)
        denied: list[AuditEvent] = []
        for event in items:
            denied = [d for d in denied if event.timestamp - d.timestamp <= window]
            if event.result == DENIED:
                denied.append(event)
            elif event.result == SUCCESS and len(denied) >= baseline.denied_threshold:
                hits.append(Hit("KN023", {"ACCESS_DENIED_THEN_SUCCEEDED"}, [*denied, event],
                                principal, {"denied_count": len(denied),
                                            "window_seconds": baseline.denied_window_seconds}))
                break
    return hits


def key_destruction(events: list[AuditEvent], baseline: Baseline) -> list[Hit]:
    """KN024: disable/schedule-delete/purge of keys or secrets by a non-automation principal."""
    grouped: dict[str, Hit] = {}
    for event in events:
        if event.operation != KEY_DESTROY or baseline.is_automation(event):
            continue
        reason = ("KEY_OR_SECRET_DESTRUCTION_BY_NON_AUTOMATION" if event.result == SUCCESS
                  else "KEY_OR_SECRET_DESTRUCTION_ATTEMPT_DENIED")
        hit = grouped.setdefault(event.principal, Hit("KN024", set(), [], event.principal))
        hit.reasons.add(reason)
        hit.events.append(event)
    return list(grouped.values())


def unexpected_key_file_access(events: list[AuditEvent], baseline: Baseline) -> list[Hit]:
    """KN025: a private-key file read/written by a process outside the expected set."""
    grouped: dict[str, Hit] = {}
    for event in _judged(events, baseline):
        if event.operation not in (KEYFILE_READ, KEYFILE_WRITE):
            continue
        if event.process and event.process in baseline.key_file_processes:
            continue
        key = f"{event.process or 'unknown'}@{event.extra.get('host') or event.source}"
        hit = grouped.setdefault(key, Hit("KN025", set(), [], key))
        hit.reasons.add("PRIVATE_KEY_FILE_WRITTEN_BY_UNEXPECTED_PROCESS"
                        if event.operation == KEYFILE_WRITE
                        else "PRIVATE_KEY_FILE_READ_BY_UNEXPECTED_PROCESS")
        hit.events.append(event)
    return list(grouped.values())


ANALYTICS = (outside_baseline, retrieval_burst, denied_then_success, key_destruction,
             unexpected_key_file_access)


def run_analytics(events: list[AuditEvent], baseline: Baseline) -> list[Hit]:
    hits: list[Hit] = []
    for analytic in ANALYTICS:
        hits.extend(analytic(events, baseline))
    return sorted(hits, key=lambda h: (h.rule_id, h.group))
