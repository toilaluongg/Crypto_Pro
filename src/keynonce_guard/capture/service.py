"""Capture (pcap/pcapng) pentest scan: parse → reassemble → dissect → detect → evidence."""

from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any
from uuid import uuid4

from ..config import Settings
from ..evidence import Fingerprinter
from ..models import EvidenceRecord, Finding, ScanSummary
from ..storage import EvidenceStore
from .cleartext import MAX_SCAN, scan_snmp, scan_stream, scan_unpacked
from .detectors import FindingBuilder, detect_application, detect_exchanges, detect_ssh, detect_tls
from .dtls import analyze_dtls
from .eap import analyze_eap
from .http import looks_like_http, pair_exchanges, parse_http_stream
from .ingest import CaptureBundle, load_capture_uploads
from .keyexchange import (
    WeakExchange,
    analyze_ike,
    analyze_kerberos_service,
    analyze_kerberos_tcp,
    analyze_kerberos_udp,
)
from .legacy import LegacyProtocols
from .observations import Context, Extractor
from .openvpn import control_channel, framed_packets
from .rdpudp import rdp_over_udp
from .reader import EARLIEST_CLOCK, ReadStats, UdpDatagram, read_packets
from .reassembly import Connection, HalfStream, reassemble
from .runs import assign_runs, summarize_runs
from .ssh import SshSession, analyze_ssh, is_ssh_connection
from .tls_session import (
    KeyLog,
    TlsSession,
    analyze_tls,
    is_tls_connection,
    tls_roles,
    upgraded_to_tls,
)
from .urls import UrlSecrets, stored_context

# Port hints only label cleartext streams for coverage reporting; detection is content-based.
TCP_PORT_HINTS = {
    21: "ftp", 23: "telnet", 25: "smtp", 587: "smtp", 110: "pop3", 143: "imap", 389: "ldap",
    1433: "tds", 3306: "mysql", 5432: "postgresql", 6379: "redis", 1883: "mqtt", 5060: "sip",
    445: "smb", 139: "smb", 88: "kerberos", 1194: "openvpn",
}
UDP_PORT_HINTS = {
    53: "dns", 88: "kerberos", 500: "ike", 4500: "ike", 69: "tftp", 123: "ntp", 5060: "sip",
    1194: "openvpn", 443: "quic", 161: "snmp", 67: "dhcp", 68: "dhcp", 5353: "mdns",
}
# What the analyzer can say about each protocol (reported so silence is never read as "safe").
ANALYSIS_LEVEL = {
    "tls": "handshake+certificate+record-nonce; payload if keylog",
    "dtls": "handshake+certificate",
    "ssh": "banner+kexinit algorithm negotiation",
    "http": "full cleartext message analysis",
    "ike": "negotiated algorithms, aggressive mode; no payload",
    "kerberos": "encryption type of tickets and replies",
    "snmp": "v1/v2c community",
    "openvpn": "TLS handshake of the control channel unless tls-crypt",
}
CLEARTEXT_LEVEL = "cleartext secret/credential pattern scan"

VERSION = "0.1.0"
TOOL_ID = "capture-protocol-analyzer"


METADATA_KEYS_PATH = re.compile(r"^/latest/meta-data/iam/security-credentials/[^/?]+")


def _overlay_exchanges(overlays: dict[str, dict[tuple[str, str, int], list[int]]]
                       ) -> list[WeakExchange]:
    """Tenant frames inside VXLAN (RFC 7348) or Geneve (RFC 8926) that this capture could read:
    neither protocol encrypts or authenticates, so whoever sits on the underlay reads and injects
    them unless IPsec or MACsec wraps the tunnel."""
    found = []
    for path, pairs in sorted(overlays.items()):
        for (source, target, port), frames in sorted(pairs.items()):
            name = "Geneve" if port == 6081 else "VXLAN"
            found.append(WeakExchange(name, "OVERLAY_FRAMES_READABLE_ON_UNDERLAY",
                                      f"{target}:{port}", path, frames[0],
                                      f"{source}:{port}->{target}:{port}",
                                      details={"inner_frames": len(frames)}))
    return found


def _metadata_exchanges(calls: list[tuple[Any, bool, bool]]) -> list[WeakExchange]:
    """A machine handed out the keys of its role to a request without a session token (IMDSv1):
    the step of the SSRF path in which a forged request reads the keys."""
    return [WeakExchange("IMDS", "METADATA_V1_GAVE_ROLE_KEYS", ctx.server, ctx.file, ctx.frame,
                         ctx.flow, details={"path": "/latest/meta-data/iam/security-credentials/"})
            for ctx, answered, token in calls if answered and not token]


# IANA TLS supported groups; the hybrid ML-KEM groups are post-quantum (draft-ietf-tls-ecdhe-mlkem)
GROUP_NAMES = {0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001D: "x25519",
               0x001E: "x448", 0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096",
               0x11EB: "SecP256r1MLKEM768 (hậu lượng tử)", 0x11EC: "X25519MLKEM768 (hậu lượng tử)",
               0x11ED: "SecP384r1MLKEM1024 (hậu lượng tử)", 0x6399: "X25519Kyber768Draft00 (thử nghiệm)",
               0x0200: "MLKEM512 (hậu lượng tử)", 0x0201: "MLKEM768 (hậu lượng tử)",
               0x0202: "MLKEM1024 (hậu lượng tử)"}

@dataclass
class CaptureStats:
    files: int = 0
    packets: int = 0
    tcp_connections: int = 0
    http_connections: int = 0
    tls_sessions: int = 0
    tls_decrypted: int = 0
    tls_not_decrypted: int = 0
    ssh_sessions: int = 0
    dtls_sessions: int = 0
    udp_datagrams: int = 0
    protocols: dict[str, int] = field(default_factory=dict)
    analysis_coverage: dict[str, str] = field(default_factory=dict)
    keylog_provided: bool = False
    aead_files: list[str] = field(default_factory=list)
    stream_gaps: int = 0
    unread: list[str] = field(default_factory=list)  # parts on which an analyser failed
    topology_roles: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    file_packets: dict[str, int] = field(default_factory=dict)
    runs: dict[str, Any] = field(default_factory=dict)
    # TLS 1.3 groups the servers chose: X25519MLKEM768 resists record-now-decrypt-later, X25519 not
    key_exchange_groups: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass(frozen=True)
class CaptureScanResult:
    summary: ScanSummary
    findings: list[Finding]
    stats: CaptureStats
    file_digests: dict[str, str]


class CaptureScanService:
    version = VERSION

    def __init__(self, settings: Settings, store: EvidenceStore | None) -> None:
        self.settings = settings
        self.store = store

    def scan_uploads(self, items: list[tuple[str, bytes]]) -> CaptureScanResult:
        return self.scan_bundle(load_capture_uploads(items, self.settings))

    def scan_bundle(self, bundle: CaptureBundle, metadata_extra: dict[str, Any] | None = None,
                    scan_prefix: str = "CS") -> CaptureScanResult:
        started = time.perf_counter()
        scan_id = f"{scan_prefix}-{uuid4().hex[:12]}"
        stats = CaptureStats(files=len(bundle.files), keylog_provided=bundle.keylog is not None)
        keylog = KeyLog(bundle.keylog)
        bundle.wipe_keylog()
        fingerprinter = Fingerprinter()  # per-scan HMAC key, never persisted
        extractor = Extractor(fingerprinter)
        urls = UrlSecrets(fingerprinter)
        sessions: list[TlsSession] = []
        ssh_sessions: list[SshSession] = []
        datagrams: list[UdpDatagram] = []
        exchanges: list[WeakExchange] = []
        file_digests = {
            item.path: "sha256:" + hashlib.sha256(item.data).hexdigest() for item in bundle.files
        }
        read_stats = ReadStats()
        legacy = LegacyProtocols(fingerprinter, extractor.result)

        def attempt(what: str, step: Callable[..., Any], *args: Any) -> Any:
            """One strange connection must not cost the scan; the report names what was not read."""
            try:
                return step(*args)
            except Exception as exc:  # noqa: BLE001
                stats.unread.append(f"{what}: {step.__name__.strip('_')} ({type(exc).__name__})")
                return []

        def dissect(conn: Connection) -> None:
            attempt(conn.flow, self._dissect, conn, keylog, extractor, urls, sessions,
                    ssh_sessions, stats)

        try:
            for capture in bundle.files:
                before = read_stats.packets
                segments, udp = read_packets(
                    capture, self.settings.max_capture_packets, read_stats
                )
                stats.file_packets[capture.path] = read_stats.packets - before
                datagrams.extend(udp)
                vpn = list(udp)
                for conn in map(tls_roles, reassemble(segments, self.settings.max_flow_bytes)):
                    stats.tcp_connections += 1
                    stats.stream_gaps += conn.to_server.gaps + conn.to_client.gaps
                    dissect(conn)
                    if not is_tls_connection(conn):
                        attempt(conn.flow, legacy.tcp, conn)
                    exchanges += attempt(conn.flow, analyze_kerberos_tcp, conn)
                    exchanges += attempt(conn.flow, analyze_kerberos_service, conn)
                    vpn += attempt(conn.flow, framed_packets, conn)
                limit = self.settings.max_flow_bytes
                for conn in (attempt("OpenVPN", control_channel, vpn, limit)
                             + attempt("RDP/UDP", rdp_over_udp, udp, limit)):
                    dissect(conn)
            logons, methods = attempt("EAP", analyze_eap, datagrams, read_stats.messages,
                                      self.settings.max_flow_bytes) or ([], [])
            for conn in logons:
                dissect(conn)
            legacy.exchanges += methods
            dtls = attempt("DTLS", analyze_dtls, datagrams)
            sessions.extend(dtls)
            stats.dtls_sessions = len(dtls)
            exchanges += attempt("IKE", analyze_ike, datagrams)
            exchanges += attempt("Kerberos/UDP", analyze_kerberos_udp, datagrams)
            attempt("SNMP", scan_snmp, datagrams, read_stats.messages, fingerprinter,
                    extractor.result)
            attempt("UDP", legacy.udp, datagrams)
            attempt("link", legacy.link, read_stats.messages)
            self._udp_inventory(datagrams, stats)
        finally:
            keylog.wipe()
        stats.packets = read_stats.packets
        stats.udp_datagrams = read_stats.udp_datagrams
        stats.protocols = dict(sorted(stats.protocols.items()))
        stats.analysis_coverage = {
            name: ANALYSIS_LEVEL.get(name.split("/")[-1], CLEARTEXT_LEVEL
                                     if name.startswith("tcp/") else "inventory only")
            for name in stats.protocols
        }
        unset = sum(first < EARLIEST_CLOCK for first, _ in read_stats.file_times.values())
        if unset:
            stats.warnings.append(f"{unset} tệp có gói mang giờ trước năm 2000: đồng hồ không "
                                  "thật, không kết luận về hạn chứng chỉ của các gói đó")
        if read_stats.unsupported_linktype:
            stats.warnings.append(
                f"{read_stats.unsupported_linktype} gói có link-type chưa hỗ trợ bị bỏ qua")
        if read_stats.undecodable:
            stats.warnings.append(f"{read_stats.undecodable} gói dị dạng không giải mã được")
        if stats.unread:
            stats.warnings.append(f"{len(stats.unread)} phần chưa phân tích được, chưa kết luận gì "
                                  "về chúng: " + "; ".join(stats.unread[:5]))
        stats.warnings = (read_stats.warnings + stats.warnings)[:50]
        stats.topology_roles = dict(sorted(bundle.topology.items()))

        extractor.finish()
        urls.resolve(extractor.result)
        builder = FindingBuilder()
        # In an active probe the client is this tool, which offers old versions on purpose.
        detect_tls(sessions, fingerprinter, builder, judge_clients=scan_prefix != "PS")
        detect_ssh(ssh_sessions, builder)
        detect_exchanges(exchanges, builder)
        detect_exchanges(legacy.exchanges, builder, "KN039")
        detect_exchanges(_overlay_exchanges(read_stats.overlays), builder, "KN052")
        detect_exchanges(_metadata_exchanges(extractor.metadata_calls), builder, "KN047")
        detect_application(extractor.result, builder)
        stats.aead_files = sorted({m.ctx.file for m in extractor.result.aead})
        findings = builder.findings(scan_id)
        runs, methods = assign_runs([c.path for c in bundle.files], bundle.run_manifest)
        stats.runs = summarize_runs(runs, methods, stats.file_packets, findings,
                                    bundle.duplicates, file_times=read_stats.file_times)
        if bundle.duplicates:
            stats.warnings.append(f"{len(bundle.duplicates)} tệp trùng nội dung bị bỏ qua để "
                                  "không đếm trùng bằng chứng")
        summary = ScanSummary(
            scan_id=scan_id,
            status="completed_with_warnings" if stats.warnings else "completed",
            file_count=len(bundle.files),
            finding_count=len(findings),
            elapsed_ms=int((time.perf_counter() - started) * 1000),
            analyzer_version=f"capture-{self.version}",
        )
        if self.store is not None:
            self._persist(summary, findings, file_digests, stats, metadata_extra or {})
        return CaptureScanResult(summary, findings, stats, file_digests)

    def _dissect(
        self,
        conn: Connection,
        keylog: KeyLog,
        extractor: Extractor,
        urls: UrlSecrets,
        sessions: list[TlsSession],
        ssh_sessions: list[SshSession],
        stats: CaptureStats,
    ) -> None:
        upgrade = None if is_tls_connection(conn) else upgraded_to_tls(conn)
        if upgrade is not None:
            # What was sent before the upgrade is cleartext; what follows is an ordinary session.
            inner, sent, received = upgrade
            if inner.client != conn.client:
                sent, received = received, sent
            before = replace(conn, to_server=conn.to_server.head(sent),
                             to_client=conn.to_client.head(received))
            self._dissect(before, keylog, extractor, urls, sessions, ssh_sessions, stats)
            conn = inner
        if is_tls_connection(conn):
            self._count(stats, "tcp/tls")
            session = analyze_tls(conn, keylog)
            sessions.append(session)
            stats.tls_sessions += 1
            chosen = session.server_hello.key_share_group if session.server_hello else None
            if chosen is not None:
                name = GROUP_NAMES.get(chosen, f"0x{chosen:04X}")
                stats.key_exchange_groups[name] = stats.key_exchange_groups.get(name, 0) + 1
            if session.decrypt_status == "decrypted":
                stats.tls_decrypted += 1
                assert session.plaintext_to_server is not None
                assert session.plaintext_to_client is not None
                urls.add_stream(bytes(session.plaintext_to_server.data[:MAX_SCAN]))
                urls.add_stream(bytes(session.plaintext_to_client.data[:MAX_SCAN]))
                self._http(conn, session.plaintext_to_server, session.plaintext_to_client,
                           "tls-decrypted", extractor, urls, stats)
                scan_stream(conn, session.plaintext_to_server, session.plaintext_to_client,
                            "tls-app-data", "tls-decrypted", extractor.fp, extractor.result)
            else:
                stats.tls_not_decrypted += 1
            return
        if is_ssh_connection(conn):
            self._count(stats, "tcp/ssh")
            ssh_sessions.append(analyze_ssh(conn))
            stats.ssh_sessions += 1
            return
        for half in (conn.to_server, conn.to_client):
            urls.add_stream(bytes(half.data[:MAX_SCAN]))
        if looks_like_http(conn.to_server.data):
            protocol = "http"
            self._http(conn, conn.to_server, conn.to_client, "cleartext", extractor, urls, stats)
        else:
            protocol = TCP_PORT_HINTS.get(conn.server[1]) or TCP_PORT_HINTS.get(
                conn.client[1], "other")
        if conn.to_server.data or conn.to_client.data:
            self._count(stats, f"tcp/{protocol}")
            scan_stream(conn, conn.to_server, conn.to_client, protocol, "cleartext",
                        extractor.fp, extractor.result)

    @staticmethod
    def _count(stats: CaptureStats, name: str) -> None:
        stats.protocols[name] = stats.protocols.get(name, 0) + 1

    def _udp_inventory(self, datagrams: list[UdpDatagram], stats: CaptureStats) -> None:
        from .dtls import dtls_payload

        flows: dict[frozenset, str] = {}
        for item in datagrams:
            key = frozenset({(item.src, item.sport), (item.dst, item.dport)})
            if key in flows:
                continue
            if dtls_payload(item.payload):
                flows[key] = "udp/dtls"
            else:
                port = min(item.sport, item.dport)
                flows[key] = "udp/" + (UDP_PORT_HINTS.get(item.dport)
                                       or UDP_PORT_HINTS.get(item.sport)
                                       or UDP_PORT_HINTS.get(port, "other"))
        for name in flows.values():
            self._count(stats, name)

    @staticmethod
    def _http(
        conn: Connection,
        to_server: HalfStream,
        to_client: HalfStream,
        transport: str,
        extractor: Extractor,
        urls: UrlSecrets,
        stats: CaptureStats,
    ) -> None:
        requests = [m for m in parse_http_stream(to_server) if m.is_request]
        responses = [m for m in parse_http_stream(to_client) if not m.is_request]
        if not requests:
            return
        stats.http_connections += 1
        for request, response in pair_exchanges(requests, responses):
            base = Context(
                file=conn.file,
                flow=conn.flow,
                server=f"{conn.server[0]}:{conn.server[1]}",
                transport=transport,
                frame=request.frame,
                ts=request.ts,
                path=(request.path or "").split("?", 1)[0],
            )
            base = stored_context(base, extractor.fp)
            urls.add_request(request.path or "", base)
            if METADATA_KEYS_PATH.match(request.path or ""):
                answered = response is not None and response.status == 200 and (
                    b"SecretAccessKey" in response.body or b"AccessKeyId" in response.body)
                token = any(k.lower() == "x-aws-ec2-metadata-token" for k in request.headers)
                extractor.metadata_calls.append((base, answered, token))
            extractor.add_exchange(request, response, base)
            if response is not None and response.unpacked:
                scan_unpacked(response.body, replace(base, frame=response.frame, ts=response.ts),
                              extractor.fp, extractor.result)

    def _persist(
        self,
        summary: ScanSummary,
        findings: list[Finding],
        file_digests: dict[str, str],
        stats: CaptureStats,
        metadata_extra: dict[str, Any],
    ) -> None:
        assert self.store is not None
        self.store.save_scan(summary, findings)
        bundle_digest = "sha256:" + hashlib.sha256(
            "\n".join(f"{k}={v}" for k, v in sorted(file_digests.items())).encode()
        ).hexdigest()
        self.store.save_scan_metadata(summary.scan_id, {
            "kind": "capture", "tool_id": TOOL_ID, "target_digests": file_digests,
            "bundle_digest": bundle_digest, "stats": stats.as_dict(), **metadata_extra,
        })
        for finding in findings:
            files = finding.evidence.get("files", [])
            self.store.add_evidence(
                finding.finding_id,
                EvidenceRecord(
                    run_id=summary.scan_id,
                    target_digest=bundle_digest,
                    tool_id=TOOL_ID,
                    tool_version=self.version,
                    rule_id=finding.rule_id,
                    observed={
                        **finding.evidence,
                        "capture_digests": {f: file_digests[f] for f in files if f in file_digests},
                        "keylog_provided": stats.keylog_provided,
                        "tls_sessions_not_decrypted": stats.tls_not_decrypted,
                    },
                ),
            )
