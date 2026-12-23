"""Untrusted capture bundle intake.

Capture files are only ever parsed as bytes. Nothing inside a bundle is imported, executed or
written to disk. A TLS key log is accepted only to decrypt the supplied captures in memory.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

from ..archives import UploadRejected, expand
from ..config import Settings
from .runs import RUNS_MANIFEST, RunManifestError, parse_runs_manifest

PCAP_MAGICS = (
    b"\xa1\xb2\xc3\xd4",
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x4d\x3c\xb2\xa1",
    b"\x34\xcd\xb2\xa1",  # Red Hat 6 with longer record headers
    b"\xa1\xb2\xcd\x34",
)
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
OTHER_CAPTURES = {b"GMBU": "Microsoft Network Monitor 2", b"RTSS": "Microsoft Network Monitor 1",
                  b"snoop\0\0\0": "Solaris snoop", b"TRSNIFF data": "Sniffer",
                  b"XCP\0": "NetXray / Windows Sniffer", b"5VIEW": "Accellent 5Views",
                  b"iptrace ": "AIX iptrace", b"\x7fver": "WildPackets EtherPeek/OmniPeek"}
CAPTURE_SUFFIXES = (".pcap", ".pcapng", ".cap")
KEYLOG_SUFFIXES = (".keylog", ".keys", "sslkeylog.txt", "sslkeylogfile.txt", "keylog.txt")
TOPOLOGY_NAME = "topology.json"
MAX_KEYLOG_BYTES = 2 * 1024 * 1024
MAX_TOPOLOGY_BYTES = 64 * 1024


class CaptureRejected(UploadRejected):
    pass


@dataclass(frozen=True)
class CaptureFile:
    path: str
    data: bytes = field(repr=False)


@dataclass
class CaptureBundle:
    files: list[CaptureFile]
    keylog: bytearray | None = field(default=None, repr=False)
    topology: dict[str, str] = field(default_factory=dict)
    run_manifest: dict[str, str] | None = None
    duplicates: dict[str, str] = field(default_factory=dict)  # skipped path -> kept path

    def wipe_keylog(self) -> None:
        if self.keylog is not None:
            for index in range(len(self.keylog)):
                self.keylog[index] = 0
            self.keylog = None


def is_capture(content: bytes) -> bool:
    return content[:4] in PCAP_MAGICS or content[:4] == PCAPNG_MAGIC


def classify(name: str, content: bytes = b"") -> str | None:
    """By content first: captures come as .dmp, .trace, .pcap1 or without any suffix."""
    if is_capture(content):
        return "capture"
    if content and any(content.startswith(magic) for magic in OTHER_CAPTURES):
        return None
    lowered = name.lower().rsplit("/", 1)[-1]
    if lowered.endswith(CAPTURE_SUFFIXES):
        return "capture"
    if lowered.endswith(KEYLOG_SUFFIXES):
        return "keylog"
    if lowered == TOPOLOGY_NAME:
        return "topology"
    if lowered == RUNS_MANIFEST:
        return "runs"
    return None


def load_capture_uploads(items: list[tuple[str, bytes]], settings: Settings) -> CaptureBundle:
    """Validate uploaded files (pcap/pcapng, optional key log/topology, or one ZIP of them)."""
    if not items:
        raise CaptureRejected("Cần ít nhất một tệp capture")
    if sum(len(content) for _, content in items) > settings.max_capture_bytes:
        raise CaptureRejected("Tổng dung lượng capture vượt giới hạn")
    names = {name for name, _ in items}
    try:
        expanded = expand(items, max_bytes=settings.max_capture_bytes,
                          max_files=20 * settings.max_capture_files)
    except UploadRejected as exc:
        raise CaptureRejected(str(exc)) from exc

    bundle = CaptureBundle(files=[])
    keylog_parts: list[bytes] = []
    seen_paths: set[str] = set()
    seen_content: dict[str, str] = {}
    for path, content in expanded:
        kind = classify(path, content)
        if kind is None:
            other = next((name for magic, name in OTHER_CAPTURES.items()
                          if content.startswith(magic)), None)
            if other:
                raise CaptureRejected(f"{path}: định dạng {other}; hãy đổi bằng lệnh "
                                      "`editcap -F pcapng tệp-cũ tệp-mới.pcapng` của Wireshark")
            if path not in names:
                continue  # a readme next to the captures of an archive
            raise CaptureRejected(f"Loại tệp không được hỗ trợ: {path}")
        if path in seen_paths:
            raise CaptureRejected(f"Tên tệp bị trùng: {path}")
        seen_paths.add(path)
        if kind == "capture":
            if not is_capture(content):
                raise CaptureRejected(f"{path}: không phải pcap/pcapng hợp lệ")
            digest = hashlib.sha256(content).hexdigest()
            if digest in seen_content:
                # identical bytes would be analysed twice and double-count findings
                bundle.duplicates[path] = seen_content[digest]
                continue
            seen_content[digest] = path
            bundle.files.append(CaptureFile(path, content))
        elif kind == "runs":
            try:
                bundle.run_manifest = parse_runs_manifest(content)
            except RunManifestError as exc:
                raise CaptureRejected(str(exc)) from exc
        elif kind == "keylog":
            keylog_parts.append(content)
        else:
            bundle.topology = _parse_topology(content)
    if not bundle.files:
        raise CaptureRejected("Bundle không chứa tệp pcap/pcapng")
    if len(bundle.files) > settings.max_capture_files:
        raise CaptureRejected("Số tệp capture vượt giới hạn")
    if keylog_parts:
        joined = b"\n".join(keylog_parts)
        if len(joined) > MAX_KEYLOG_BYTES:
            raise CaptureRejected("Key log vượt giới hạn")
        bundle.keylog = bytearray(joined)
    bundle.files.sort(key=lambda item: item.path)
    return bundle


def _parse_topology(content: bytes) -> dict[str, str]:
    if len(content) > MAX_TOPOLOGY_BYTES:
        raise CaptureRejected("topology.json vượt giới hạn")
    try:
        raw = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CaptureRejected("topology.json không hợp lệ") from exc
    hosts = raw.get("hosts") if isinstance(raw, dict) else None
    if not isinstance(hosts, dict):
        raise CaptureRejected("topology.json cần object 'hosts'")
    result: dict[str, str] = {}
    for address, role in list(hosts.items())[:256]:
        if isinstance(address, str) and isinstance(role, str) and len(role) <= 40:
            result[address[:64]] = role
    return result
