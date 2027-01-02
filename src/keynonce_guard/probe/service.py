"""Run scope-guarded probes and analyze them with the capture pipeline.

Flow: scope check (deny by default, audited) -> read-only TLS/SSH probes with rate limit and a
connection budget -> the recorded bytes become a pcapng evidence file -> the existing capture
analyzer produces findings, CVE/ATT&CK enrichment and the report exactly as for an upload.
"""

from __future__ import annotations

import re
import socket
import time
from dataclasses import dataclass, field
from typing import Any

from ..capture.ingest import CaptureBundle, CaptureFile
from ..capture.service import CaptureScanResult, CaptureScanService
from ..config import Settings
from ..storage import EvidenceStore
from .recorder import RecordedConnection, write_pcapng
from .scope import Scope, ScopeError
from .ssh_probe import probe_ssh
from .tls_probe import HANDSHAKE_VARIANTS, LEGACY_OFFERS, run_tls_probes

PROBE_TOOL_ID = "scope-guarded-endpoint-probe"
PEEK_SECONDS = 1.0


class ProbeDenied(ScopeError):
    pass


@dataclass
class TargetReport:
    host: str
    port: int
    address: str | None
    protocol: str | None
    decision: str
    reason: str
    results: list[dict[str, Any]] = field(default_factory=list)
    capture_file: str | None = None


@dataclass
class ProbeResult:
    scope: dict[str, Any]
    targets: list[TargetReport]
    capture: CaptureScanResult | None
    captures: dict[str, bytes] = field(default_factory=dict, repr=False)

    def public(self) -> dict[str, Any]:
        return {
            "scope": self.scope,
            "targets": [t.__dict__ for t in self.targets],
            "scan_id": self.capture.summary.scan_id if self.capture else None,
            "finding_count": len(self.capture.findings) if self.capture else 0,
        }


def _in(host: str, network) -> bool:
    import ipaddress

    try:
        return ipaddress.ip_address(host) in network
    except ValueError:
        return False


def _safe_name(host: str, port: int) -> str:
    return f"probe-{re.sub(r'[^A-Za-z0-9.-]', '_', host)[:80]}-{port}.pcapng"


class _Pacer:
    def __init__(self, scope: Scope) -> None:
        self.interval = 1.0 / scope.rate_limit_per_second
        self.budget = scope.max_connections
        self.last = 0.0

    def __call__(self) -> None:
        if self.budget <= 0:
            raise ProbeDenied("connection budget of the scope exhausted")
        self.budget -= 1
        wait = self.last + self.interval - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self.last = time.monotonic()


class ProbeService:
    def __init__(self, settings: Settings, store: EvidenceStore | None) -> None:
        self.settings = settings
        self.store = store

    def _audit(self, action: str, target: str, decision: str, reason: str) -> None:
        if self.store is not None:
            self.store.add_audit(action, target, decision, reason)

    def run(self, scope: Scope, targets: list[tuple[str, int]] | None = None,
            resolver=None) -> ProbeResult:
        if scope.expired():
            self._audit("probe", scope.name, "deny", "scope_expired")
            raise ProbeDenied(f"scope '{scope.name}' expired at {scope.expires_at.isoformat()}")
        if targets is None:
            wanted = [(h, p, protos) for h, p, protos in scope.expand()]
        else:
            wanted = []
            listed = {(t.host, port): t for t in scope.targets for port in t.ports}
            for host, port in targets:
                target = listed.get((host.lower(), port))
                if target is not None and target.network is not None and "/" in host:
                    wanted += [(h, p, protos) for h, p, protos in scope.expand()
                               if p == port and target.network is not None
                               and _in(h, target.network)]
                else:
                    wanted.append((host, port, ("tls", "ssh")))
        reports: list[TargetReport] = []
        connections: dict[str, list[RecordedConnection]] = {}
        keylog = bytearray()
        pacer = _Pacer(scope)
        try:
            for host, port, protocols in wanted:
                report = self._probe_target(scope, host, port, protocols, pacer, keylog,
                                            connections, resolver)
                reports.append(report)
        except ProbeDenied as exc:
            self._audit("probe", scope.name, "stop", str(exc))
            reports.append(TargetReport("-", 0, None, None, "stopped", str(exc)))
        captures = {name: write_pcapng(conns) for name, conns in connections.items() if conns}
        capture_result = None
        if captures:
            bundle = CaptureBundle([CaptureFile(name, data) for name, data in captures.items()],
                                   keylog=keylog if keylog else None)
            capture_result = CaptureScanService(self.settings, self.store).scan_bundle(
                bundle,
                metadata_extra={
                    "kind": "probe",
                    "tool_id": PROBE_TOOL_ID,
                    "scope": scope.public(),
                    "probe_targets": [t.__dict__ for t in reports],
                },
                scan_prefix="PS",
            )
            if self.store is not None:
                for report in reports:
                    if report.decision == "allow":
                        self.store.add_audit("probe", f"{report.host}:{report.port}", "done",
                                             f"{len(report.results)} probes",
                                             capture_result.summary.scan_id)
        for index in range(len(keylog)):
            keylog[index] = 0
        return ProbeResult(scope.public(), reports, capture_result, captures)

    def _probe_target(self, scope: Scope, host: str, port: int, protocols: tuple[str, ...],
                      pacer: _Pacer, keylog: bytearray,
                      connections: dict[str, list[RecordedConnection]], resolver) -> TargetReport:
        label = f"{host}:{port}"
        decisions = {proto: scope.check(host, port, proto, resolver=resolver)
                     for proto in ("tls", "ssh") if proto in protocols}
        allowed = {p: d for p, d in decisions.items() if d.allowed}
        if not allowed:
            reason = next(iter(decisions.values())).reason if decisions else "not_in_scope"
            self._audit("probe", label, "deny", reason)
            return TargetReport(host, port, None, None, "deny", reason)
        address = next(iter(allowed.values())).address
        assert address is not None
        self._audit("probe", f"{label} ({address})", "allow",
                    next(iter(allowed.values())).reason)
        report = TargetReport(host, port, address, None, "allow", "in_scope")
        name = _safe_name(host, port)
        conns = connections.setdefault(name, [])
        report.capture_file = name
        protocol, sock, rec, initial = self._detect(address, port, allowed, pacer,
                                                    scope.timeout_seconds)
        report.protocol = protocol
        if protocol == "ssh":
            result = probe_ssh(address, port, scope.timeout_seconds, sock, rec, initial)
            if result.connection is not None:
                conns.append(result.connection)
            report.results.append(result.public())
        elif protocol == "tls":
            for result in run_tls_probes(address, port, host, scope.timeout_seconds, keylog, pacer):
                if result.connection is not None and result.connection.chunks:
                    conns.append(result.connection)
                report.results.append(result.public())
        else:
            report.reason = protocol_error = "unreachable_or_unknown_protocol"
            self._audit("probe", label, "result", protocol_error)
        return report

    @staticmethod
    def _detect(address: str, port: int, allowed: dict[str, Any], pacer: _Pacer, timeout: float):
        """Decide TLS vs SSH. SSH servers speak first; a TLS server waits for a ClientHello."""
        if list(allowed) == ["tls"]:
            return "tls", None, None, b""
        pacer()
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((address, port))
        except OSError:
            sock.close()
            return None, None, None, b""
        local = sock.getsockname()
        rec = RecordedConnection(client=(local[0], local[1]), server=(address, port))
        sock.settimeout(PEEK_SECONDS if "tls" in allowed else timeout)
        try:
            first = sock.recv(4096)
        except TimeoutError:
            first = b""
        except OSError:
            first = b""
        sock.settimeout(timeout)
        if first and b"SSH-" in first[:4096] and "ssh" in allowed:
            rec.received(first)
            return "ssh", sock, rec, first
        sock.close()
        if "tls" in allowed:
            return "tls", None, None, b""
        return None, None, None, b""


PROBE_VARIANTS = list(HANDSHAKE_VARIANTS) + list(LEGACY_OFFERS)
