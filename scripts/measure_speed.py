"""Time and peak memory of one scan of each kind.

    python scripts/measure_speed.py [--runs 5] [--out docs/evidence/performance.json]

Every run is a new process, so the caches of one run do not help the next. The time covers the scan
itself with its writes to SQLite, not the start of Python; the memory is the peak of the process.
Advisories come from the pinned snapshot (offline), so the network is not part of the numbers.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import io
import json
import os
import platform
import resource
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FLOWS, PACKETS_PER_FLOW, EVENTS = 1000, 100, 40_000


def capture() -> bytes:
    """1,000 plain HTTP connections of 100 data packets each."""
    import dpkt

    out = io.BytesIO()
    writer = dpkt.pcap.Writer(out)
    filler = b"x" * 400
    for flow in range(FLOWS):
        seq = 1000
        for number in range(PACKETS_PER_FLOW):
            body = (b"POST /items HTTP/1.1\r\nHost: shop.example\r\nContent-Length: 39600\r\n\r\n"
                    if number == 0 else filler)
            tcp = dpkt.tcp.TCP(sport=20000 + flow, dport=80, seq=seq, ack=1,
                               flags=dpkt.tcp.TH_ACK, data=body)
            ip = dpkt.ip.IP(src=socket.inet_aton("10.0.0.2"), dst=socket.inet_aton("10.0.0.3"),
                            p=6, data=tcp)
            ip.len = len(ip)
            frame = dpkt.ethernet.Ethernet(src=b"\2" * 6, dst=b"\4" * 6, data=ip)
            writer.writepkt(bytes(frame), ts=1.7e9 + flow + number / 1000)
            seq += len(body)
    return out.getvalue()


def telemetry() -> bytes:
    """40,000 encryptions over two starts of one service; the counter goes on, so none repeats."""
    start = datetime(2026, 12, 1, tzinfo=UTC)
    key_id = "sha256:" + hashlib.sha256(b"key").hexdigest()
    lines = []
    for number in range(EVENTS):
        nonce = struct.pack(">Q", number).rjust(12, b"\0")
        lines.append(json.dumps({
            "event_id": f"e{number}", "timestamp": (start + timedelta(seconds=number)).isoformat(),
            "component_id": "api", "device_id": "d1", "boot_id": f"b{number * 2 // EVENTS}",
            "worker_id": "w1", "operation": "encrypt", "material_type": "nonce",
            "algorithm_profile": "AES-256-GCM", "generator_provider": "counter",
            "key_id_hash": key_id, "value_bits": 96,
            "value_fingerprint": "hmac-sha256:" + hmac.new(b"k" * 32, nonce, "sha256").hexdigest(),
        }))
    return "\n".join(lines).encode()


def source_files() -> list[tuple[str, bytes]]:
    base = ROOT / "src" / "keynonce_guard"
    return [(str(p.relative_to(base)), p.read_bytes()) for p in sorted(base.rglob("*.py"))]


def child(kind: str, prepared: Path) -> dict:
    from keynonce_guard.assessment import AssessmentService
    from keynonce_guard.capture.service import CaptureScanService
    from keynonce_guard.config import Settings
    from keynonce_guard.ingest import SourceFile
    from keynonce_guard.service import ScanService
    from keynonce_guard.storage import EvidenceStore
    from keynonce_guard.telemetry import TelemetryScanService

    with tempfile.TemporaryDirectory() as folder:
        settings = replace(Settings.from_env(), db_path=Path(folder) / "speed.db", offline=True,
                           ai_enabled=False)
        store = EvidenceStore(settings.db_path)
        if kind == "source":
            files = [SourceFile(p, d.decode("utf-8")) for p, d in source_files()]
        else:
            data = (prepared / kind).read_bytes()
        begin = time.perf_counter()
        if kind == "source":
            ScanService(settings, store).scan_sources(files)
        elif kind == "capture":
            stats = CaptureScanService(settings, store).scan_uploads([("speed.pcap", data)]).stats
            assert stats.packets == FLOWS * PACKETS_PER_FLOW
        elif kind == "telemetry":
            TelemetryScanService(store).scan_jsonl(data)
        else:
            AssessmentService(settings, store).run([("release-1.4.0.zip", data)])
        seconds = time.perf_counter() - begin
    # Linux gives kilobytes
    return {"seconds": seconds, "peak_mb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024}


def cpu_name() -> str:
    for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
        if line.startswith("model name"):
            return line.split(":", 1)[1].strip()
    return platform.machine()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--out", type=Path, default=ROOT / "docs/evidence/performance.json")
    parser.add_argument("--child", nargs=2, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.child:
        print(json.dumps(child(args.child[0], Path(args.child[1]))))
        return
    sources = source_files()
    lines = sum(data.count(b"\n") for _, data in sources)
    with tempfile.TemporaryDirectory() as folder:
        prepared = Path(folder)
        (prepared / "capture").write_bytes(capture())
        (prepared / "telemetry").write_bytes(telemetry())
        (prepared / "assessment").write_bytes(
            (ROOT / "examples/assessment/release-1.4.0.zip").read_bytes())
        size = {p.name: p.stat().st_size for p in prepared.iterdir()}
        inputs = {
            "source": {"what": "Mã Python của chính công cụ", "files": len(sources), "lines": lines,
                       "bytes": sum(len(d) for _, d in sources)},
            "capture": {"what": "PCAP dựng sẵn, HTTP dạng rõ", "packets": FLOWS * PACKETS_PER_FLOW,
                        "connections": FLOWS, "bytes": size["capture"]},
            "telemetry": {"what": "Sự kiện nonce dựng sẵn, không lặp", "events": EVENTS,
                          "bytes": size["telemetry"]},
            "assessment": {"what": "Gói mẫu release-1.4.0.zip, đủ mười bước",
                           "bytes": size["assessment"]},
        }
        results = {}
        for kind, about in inputs.items():
            runs = [json.loads(subprocess.run(
                [sys.executable, __file__, "--child", kind, folder], check=True,
                capture_output=True, text=True).stdout) for _ in range(args.runs)]
            seconds = [r["seconds"] for r in runs]
            results[kind] = {
                "input": about, "seconds_median": round(statistics.median(seconds), 2),
                "seconds_min_max": [round(min(seconds), 2), round(max(seconds), 2)],
                "peak_mb_median": round(statistics.median(r["peak_mb"] for r in runs))}
            print(kind, results[kind])
    args.out.write_text(json.dumps({
        "title": "Thời gian và bộ nhớ của một lần quét", "script": "scripts/measure_speed.py",
        "runs_each": args.runs, "measured_on": datetime.now(UTC).date().isoformat(),
        "machine": {"cpu": cpu_name(), "cores": os.cpu_count(), "system": platform.system(),
                    "memory_gb": round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
                                       / 2**30),
                    "python": platform.python_version()},
        "results": results,
        "limits": ["PCAP và telemetry là dữ liệu dựng sẵn, đều và không có lỗi",
                   "Dữ liệu thật có thể chậm hơn", "Mỗi lần quét chạy trên một nhân",
                   "Không tính thời gian hỏi OSV qua mạng", "Một máy ảo, một cấu hình"],
    }, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
