"""Build the two example release packages in examples/assessment/ (project-owned data only).

One service, two builds: 1.4.0 loses its nonce counter on restart, 1.4.1 keeps it. The JUnit files
are the real outcome of examples/assessment/tests against each build; the captures come from the
SecureVault lab; telemetry holds fingerprints only.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).parents[1]
OUT = ROOT / "examples" / "assessment"
LAB = ROOT / "corpus" / "pcap" / "lab" / "development"
KEY_ID = "arn:aws:kms:ap-southeast-1:111122223333:key/message-key-2026"
OLD_KEY_ID = "arn:aws:kms:ap-southeast-1:111122223333:key/message-key-2025"
STAMP = (2026, 12, 1, 0, 0, 0)


def _key_hash(key_id: str) -> str:
    return "sha256:" + hashlib.sha256(key_id.encode()).hexdigest()


def telemetry(fixed: bool) -> bytes:
    rows = []
    for boot in range(2):
        for i in range(1, 21):
            counter = i + (20 * boot if fixed else 0)
            # 1.4.0 still encrypts with last year's key on the second boot
            key_id = OLD_KEY_ID if not fixed and boot and i > 18 else KEY_ID
            value = hmac.new(b"example-monitoring-key", counter.to_bytes(12, "big"),
                             hashlib.sha256).hexdigest()
            rows.append({
                "event_id": f"b{boot}-{i:03}", "timestamp": f"2026-12-01T0{8 + boot}:00:{i:02}Z",
                "component_id": "message-api", "device_id": "vault-01", "boot_id": f"boot-{boot}",
                "worker_id": "w0", "operation": "encrypt", "material_type": "nonce",
                "algorithm_profile": "AES-256-GCM", "key_id_hash": _key_hash(key_id),
                "value_fingerprint": f"hmac-sha256:{value}", "value_bits": 96, "counter": counter,
                "generator_provider": "counter", "lifecycle_state": "active"})
    return "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows).encode()


def junit(version: str, source: Path) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "junit.xml"
        subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-c", os.devnull,
             str(OUT / "tests" / "service_crypto_checks.py"), f"--junitxml={report}"],
            check=True, stdout=subprocess.DEVNULL,
            env={**os.environ, "SERVICE_SOURCE": str(source), "SERVICE_VERSION": version})
        text = report.read_text(encoding="utf-8")
    # drop what changes between two runs, so the package digest is stable
    text = re.sub(r' (timestamp|time|hostname)="[^"]*"', "", text)
    return text.encode()


def package(version: str) -> dict[str, bytes]:
    fixed = version == "1.4.1"
    source = OUT / "service" / f"v{version}" / "vault.py"
    lab = LAB / ("safe-counter-nonce-persistent" if fixed else "counter-reset-on-restart")
    captures = sorted(lab.glob("*.pcapng"))
    keys = f"""keys:
  - key_id: {KEY_ID}
    owner: message-team
    purpose: [encrypt]
    algorithm: AES-256
    state: active
    created: 2026-01-05
    expires: 2027-06-30
    rotation: {{enabled: true, period_days: 180, last_rotated: 2026-10-01}}
  - key_id: {OLD_KEY_ID}
    owner: message-team
    purpose: [encrypt]
    algorithm: AES-256
    state: disabled
    created: 2025-01-05
    expires: 2026-01-31
"""
    target = f"""# Bản build được đánh giá và người cho phép. Sửa cho đúng hệ thống của bạn.
name: securevault-message-api
version: {version}
commit: {hashlib.sha1(source.read_bytes()).hexdigest()}
environment: staging
authorized_by: Release owner (ví dụ)
expires_at: 2030-12-31
tests:
  known_answer: [test_gcm_known_answer]
  tamper_rejected: ["test_modified_message_is_rejected[12]", "test_modified_message_is_rejected[-1]"]
  restart: [test_nonce_unique_after_restart]
  concurrency: [test_nonce_unique_across_threads]
"""
    logs = (ROOT / "corpus" / "hunt" / "cases" / "ct-burst-benign-automation" if fixed
            else ROOT / "examples" / "hunt")
    files = {
        "target.yaml": target.encode(),
        "src/vault.py": source.read_bytes(),
        "requirements.txt": (b"cryptography==50.0.0\npyjwt==2.15.0\n" if fixed
                             else b"cryptography==3.2\npyjwt==1.7.1\n"),
        "config/nginx.conf": (ROOT / "examples/configs/hardened/nginx.conf").read_bytes(),
        "keys/inventory.yaml": keys.encode(),
        "telemetry/nonce-events.jsonl": telemetry(fixed),
        "logs/cloudtrail.json": (logs / ("cloudtrail.json" if fixed
                                          else "cloudtrail-burst.json")).read_bytes(),
        "logs/baseline.yaml": (logs / "baseline.yaml").read_bytes(),
        "reports/crypto-tests.xml": junit(version, source),
        "run1/sslkeylog.txt": (lab / "sslkeylog.txt").read_bytes(),
    }
    for capture in captures:
        run = "run2" if capture.name.startswith("04") else "run1"
        files[f"{run}/{capture.name}"] = capture.read_bytes()
    return files


def main() -> None:
    for version in ("1.4.0", "1.4.1"):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in sorted(package(version).items()):
                info = zipfile.ZipInfo(name, STAMP)
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(info, data)
        path = OUT / f"release-{version}.zip"
        path.write_bytes(buffer.getvalue())
        print(path.relative_to(ROOT), len(buffer.getvalue()),
              hashlib.sha256(buffer.getvalue()).hexdigest())


if __name__ == "__main__":
    main()
