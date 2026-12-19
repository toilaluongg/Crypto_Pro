"""Authorization scope for active probing (deny by default).

A probe may only connect to a host/port that an explicit, unexpired scope document lists. The
scope check resolves the name once and the probe then connects to that exact address, so a DNS
change between check and connect cannot redirect traffic outside the authorized set.
"""

from __future__ import annotations

import hashlib
import ipaddress
import socket
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import yaml

MAX_TARGETS = 256
MAX_PORTS = 32
MAX_CIDR_ADDRESSES = 1024  # a scope may not authorize sweeping large ranges


class ScopeError(ValueError):
    """The scope document is invalid or does not authorize the requested action."""


@dataclass(frozen=True)
class ScopeTarget:
    host: str
    ports: tuple[int, ...]
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None
    protocols: tuple[str, ...] = ("tls", "ssh")


@dataclass(frozen=True)
class Decision:
    allowed: bool
    host: str
    port: int
    address: str | None
    reason: str


@dataclass(frozen=True)
class Scope:
    name: str
    authorized_by: str
    expires_at: datetime
    targets: tuple[ScopeTarget, ...]
    rate_limit_per_second: float = 2.0
    timeout_seconds: float = 5.0
    max_connections: int = 64
    notes: str = ""
    raw_digest: str = field(default="", compare=False)

    def expired(self, now: datetime | None = None) -> bool:
        return (now or datetime.now(UTC)) >= self.expires_at

    def public(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "authorized_by": self.authorized_by,
            "expires_at": self.expires_at.isoformat(),
            "targets": [{"host": t.host, "ports": list(t.ports), "protocols": list(t.protocols)}
                        for t in self.targets],
            "rate_limit_per_second": self.rate_limit_per_second,
            "timeout_seconds": self.timeout_seconds,
            "max_connections": self.max_connections,
            "scope_digest": self.raw_digest,
        }

    def check(self, host: str, port: int, protocol: str, *,
              now: datetime | None = None, resolver=None) -> Decision:
        host = host.strip().lower().rstrip(".")
        if self.expired(now):
            return Decision(False, host, port, None, "scope_expired")
        resolve = resolver or _resolve
        for target in self.targets:
            if port not in target.ports or protocol not in target.protocols:
                continue
            if target.network is None and target.host == host:
                try:
                    return Decision(True, host, port, resolve(host), "listed_host")
                except OSError:
                    return Decision(False, host, port, None, "resolution_failed")
            if target.network is not None:
                try:
                    address = resolve(host)
                except OSError:
                    return Decision(False, host, port, None, "resolution_failed")
                if ipaddress.ip_address(address) in target.network:
                    return Decision(True, host, port, address, "address_in_listed_network")
        return Decision(False, host, port, None, "not_in_scope")

    def expand(self) -> list[tuple[str, int, tuple[str, ...]]]:
        """Every (host, port, allowed protocols) listed; small networks expand to addresses."""
        items: list[tuple[str, int, tuple[str, ...]]] = []
        for target in self.targets:
            if target.network is None:
                hosts = [target.host]
            elif target.network.num_addresses <= 2:
                hosts = [str(a) for a in target.network]
            else:
                hosts = [str(a) for a in target.network.hosts()]
            for host in hosts:
                for port in target.ports:
                    items.append((host, port, target.protocols))
        return items


def _is_ipv6ish(host: str) -> bool:
    try:
        ipaddress.ip_network(host, strict=False)
    except ValueError:
        return False
    return True


def _resolve(host: str) -> str:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    if not infos:
        raise OSError("no address")
    return str(infos[0][4][0])


def _parse_time(value: Any) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, date):
        parsed = datetime(value.year, value.month, value.day, tzinfo=UTC)
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError as exc:
            raise ScopeError("expires_at must be an ISO-8601 timestamp") from exc
    else:
        raise ScopeError("expires_at is required")
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def parse_scope(data: bytes | str) -> Scope:
    raw = data.encode() if isinstance(data, str) else data
    if len(raw) > 64 * 1024:
        raise ScopeError("scope document exceeds 64 KiB")
    try:
        doc = yaml.safe_load(raw.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ScopeError("scope must be UTF-8 YAML or JSON") from exc
    if not isinstance(doc, dict):
        raise ScopeError("scope must be a mapping")
    name = str(doc.get("name") or "").strip()
    authorized_by = str(doc.get("authorized_by") or "").strip()
    if not name or not authorized_by:
        raise ScopeError("scope requires name and authorized_by (who authorized the test)")
    expires_at = _parse_time(doc.get("expires_at"))
    targets_raw = doc.get("targets")
    if not isinstance(targets_raw, list) or not targets_raw:
        raise ScopeError("scope requires a non-empty targets list")
    if len(targets_raw) > MAX_TARGETS:
        raise ScopeError(f"scope lists more than {MAX_TARGETS} targets")
    targets: list[ScopeTarget] = []
    for index, item in enumerate(targets_raw, 1):
        if not isinstance(item, dict):
            raise ScopeError(f"target {index}: mapping required")
        host = str(item.get("host") or "").strip().lower().rstrip(".")
        if not host or any(ch in host for ch in " \\@?#:") and not _is_ipv6ish(host):
            raise ScopeError(f"target {index}: invalid host")
        if "*" in host:
            raise ScopeError(f"target {index}: wildcards are not allowed")
        network = None
        if "/" in host:
            try:
                network = ipaddress.ip_network(host, strict=False)
            except ValueError as exc:
                raise ScopeError(f"target {index}: invalid CIDR") from exc
            if network.num_addresses > MAX_CIDR_ADDRESSES:
                raise ScopeError(f"target {index}: CIDR larger than {MAX_CIDR_ADDRESSES} addresses")
        else:
            try:
                network = ipaddress.ip_network(host)  # a bare IP is a /32 or /128
            except ValueError:
                network = None
        ports_raw = item.get("ports")
        if not isinstance(ports_raw, list) or not ports_raw or len(ports_raw) > MAX_PORTS:
            raise ScopeError(f"target {index}: ports must list 1..{MAX_PORTS} ports")
        ports: list[int] = []
        for port in ports_raw:
            if not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536:
                raise ScopeError(f"target {index}: invalid port {port!r}")
            ports.append(port)
        protocols = item.get("protocols", ["tls", "ssh"])
        if not isinstance(protocols, list) or not set(protocols) <= {"tls", "ssh"} or not protocols:
            raise ScopeError(f"target {index}: protocols must be a subset of [tls, ssh]")
        targets.append(ScopeTarget(host, tuple(sorted(set(ports))), network,
                                   tuple(dict.fromkeys(protocols))))

    def number(key: str, default: float, low: float, high: float) -> float:
        value = doc.get(key, default)
        if not isinstance(value, (int, float)) or isinstance(value, bool) or not low <= value <= high:
            raise ScopeError(f"{key} must be between {low} and {high}")
        return float(value)

    return Scope(
        name=name[:120],
        authorized_by=authorized_by[:200],
        expires_at=expires_at,
        targets=tuple(targets),
        rate_limit_per_second=number("rate_limit_per_second", 2.0, 0.1, 20.0),
        timeout_seconds=number("timeout_seconds", 5.0, 0.5, 30.0),
        max_connections=int(number("max_connections", 64, 1, 1000)),
        notes=str(doc.get("notes") or "")[:500],
        raw_digest="sha256:" + hashlib.sha256(raw).hexdigest(),
    )


def load_scope(path: Path) -> Scope:
    return parse_scope(path.read_bytes())


__all__ = ["Decision", "Scope", "ScopeError", "ScopeTarget", "load_scope", "parse_scope"]
