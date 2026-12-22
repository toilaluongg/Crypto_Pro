"""Crypto tests of the example service; ``scripts/build_assessment_example.py`` runs them for real.

The 1.4.0 restart test only builds a second object in the same process, so it passes although the
service repeats nonces after a real restart. The assessment reports that contradiction.
"""

import importlib.util
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

SOURCE = Path(os.environ["SERVICE_SOURCE"])
PERSISTENT = os.environ["SERVICE_VERSION"] != "1.4.0"
spec = importlib.util.spec_from_file_location("vault", SOURCE)
vault = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vault)


def _box(tmp_path, key):
    return vault.MessageBox(key, tmp_path / "nonce") if PERSISTENT else vault.MessageBox(key)


def test_gcm_known_answer():
    # McGrew and Viega, GCM specification, test case 14 (AES-256, zero key, IV and block)
    box = vault.AESGCM(bytes(32))
    assert box.encrypt(bytes(12), bytes(16), None).hex() == (
        "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")


@pytest.mark.parametrize("position", [12, -1])
def test_modified_message_is_rejected(tmp_path, position):
    box = _box(tmp_path, os.urandom(32))
    blob = bytearray(box.seal(b"hello", b"ctx"))
    blob[position] ^= 1
    with pytest.raises(InvalidTag):
        box.open(bytes(blob), b"ctx")


def test_nonce_unique_after_restart(tmp_path):
    key = os.urandom(32)
    if not PERSISTENT:
        blobs = [_box(tmp_path, key).seal(b"m", b"") for _ in range(4)]
    else:
        code = ("import importlib.util,sys;from pathlib import Path;"
                "s=importlib.util.spec_from_file_location('vault',sys.argv[1]);"
                "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);"
                "print(m.MessageBox(bytes.fromhex(sys.stdin.read()),Path(sys.argv[2]))"
                ".seal(b'm',b'').hex())")
        blobs = [bytes.fromhex(subprocess.run(
            [sys.executable, "-c", code, str(SOURCE), str(tmp_path / "nonce")], input=key.hex(),
            capture_output=True, text=True, check=True).stdout) for _ in range(4)]
    assert len({b[:12] for b in blobs}) == len(blobs)


def test_nonce_unique_across_threads(tmp_path):
    box = _box(tmp_path, os.urandom(32))
    with ThreadPoolExecutor(8) as pool:
        blobs = list(pool.map(lambda _: box.seal(b"m", b""), range(200)))
    assert len({b[:12] for b in blobs}) == len(blobs)
