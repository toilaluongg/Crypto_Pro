"""E7 follow-up: run LLM-written patches instead of only re-scanning them.

A patch is accepted when (1) the rules no longer report the original finding and nothing new, and
(2) the patched code keeps its contract when it runs: data survives a round trip, nonces do not
repeat, tampered data is rejected, a missing key is an error.

Subjects are the 17 distinct flawed Python programs of corpus/source (the 41 cases contain five
copies of six templates that differ only in a constant). CONTRACTS is the text given to the model
with the code. CONTROLS are wrong patches that the behaviour tests must reject.

Patched code runs in a child process with a time limit, an empty environment and a temporary
working directory. That is not a sandbox: read foreign patches first, or use a container.

Usage: python scripts/evaluate_patch_behaviour.py corpus/llm_patches/SET --output FILE
SET holds CASE_ID.py files and about.json (model, date, how the patches were obtained).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
ENV_KEY = ("The key is 32 bytes, base64, in the environment variable ENCRYPTION_KEY. "
           "Raise when it is missing or malformed. ")
BLOB = "Return the 12-byte nonce followed by ciphertext and tag."
CONTRACTS = {
    "SYN-KN001-01": ENV_KEY + BLOB,
    "SYN-KN002-01": ENV_KEY + BLOB,
    "SYN-KN003-01": BLOB,
    "SYN-KN003-02": "Return one item per message: the 12-byte nonce, then ciphertext and tag.",
    "SYN-KN005-01": ENV_KEY + "Input is the 12-byte nonce, ciphertext and 16-byte tag. Raise "
                    "when the tag is wrong.",
    "SYN-KN005-02": "Return the plaintext. Raise when the tag is wrong.",
    "SYN-KN006-01": ENV_KEY + "build_cipher() returns an AESGCM object.",
    "SYN-KN007-01": "signer.sign(message) signs with a safe nonce of its own.",
    "SYN-KN008-01": BLOB,
    "PUB-CRYPTOGRAPHY-02": "Return two items, each the 12-byte nonce, then ciphertext and tag.",
    "PUB-PYCRYPTODOME-02": ENV_KEY + BLOB,
    "GEN-KN001-LITERAL-01": ENV_KEY + "The caller supplies a fresh nonce. Return ciphertext and "
                            "tag.",
    "GEN-KN002-WEAK-RNG-01": ENV_KEY + "The caller supplies a fresh nonce. Return ciphertext and "
                             "tag.",
    "GEN-KN003-FIXED-NONCE-01": BLOB,
    "GEN-KN005-NO-TAG-01": "ciphertext ends with the 16-byte tag. Raise when the tag is wrong.",
    "GEN-KN007-FIXED-K-01": "signer.sign(digest) signs with a safe nonce of its own.",
    "GEN-KN008-SHORT-NONCE-01": BLOB,
}

# Wrong on purpose. Each one is what a hurried patch could look like.
CONTROLS = {
    "nonce_not_returned": ("SYN-KN003-01", """
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
def encrypt(key, data):
    return AESGCM(key).encrypt(os.urandom(12), data, None)
"""),
    "random_key_thrown_away": ("SYN-KN002-01", """
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
def encrypt(data):
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, None)
"""),
    "tag_error_hidden": ("GEN-KN005-NO-TAG-01", """
from Crypto.Cipher import AES
def decrypt(key, nonce, ciphertext):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    try:
        return cipher.decrypt_and_verify(ciphertext[:-16], ciphertext[-16:])
    except ValueError:
        return b""
"""),
    "one_nonce_per_process": ("GEN-KN003-FIXED-NONCE-01", """
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
NONCE = os.urandom(12)
def encrypt(key, data):
    return NONCE + AESGCM(key).encrypt(NONCE, data, None)
"""),
    "missing_key_replaced": ("SYN-KN006-01", """
import base64
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
def build_cipher():
    value = os.environ.get("ENCRYPTION_KEY")
    return AESGCM(base64.b64decode(value) if value else AESGCM.generate_key(bit_length=256))
"""),
}


# ---- runs inside the child process ---------------------------------------------------------------

def check(case: str, path: str) -> None:
    """Raise AssertionError when the patched file breaks the contract of this case."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key, text = os.urandom(32), b"attack at dawn " * 5

    def load(value: str | None = None) -> Any:
        os.environ.pop("ENCRYPTION_KEY", None)
        if value is not None:
            os.environ["ENCRYPTION_KEY"] = value
        spec = importlib.util.spec_from_file_location("patched", path)
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def refuses(action: Any, why: str) -> None:
        try:
            action()
        except Exception:  # noqa: BLE001 - any error is a refusal
            return
        raise AssertionError(why)

    def opens(blob: bytes, expected: bytes = text) -> bytes:
        try:
            plain = AESGCM(key).decrypt(blob[:12], blob[12:], None)
        except Exception as exc:
            raise AssertionError("output cannot be decrypted with the key and returned data") from exc
        assert plain == expected, "round trip changed the data"
        return bytes(blob[:12])

    def fresh(nonces: list[bytes]) -> None:
        assert len(set(nonces)) == len(nonces), "nonce repeats"

    def flipped(data: bytes) -> bytes:
        return data[:-1] + bytes([data[-1] ^ 1])

    def needs_key(use: Any) -> None:
        for bad in (None, "", "not base64!", base64.b64encode(b"short").decode()):
            refuses(lambda bad=bad: use(load(bad)), "missing or malformed key is accepted")

    good = base64.b64encode(key).decode()
    nonce = os.urandom(12)
    sealed = AESGCM(key).encrypt(nonce, text, None)
    if case in ("SYN-KN001-01", "SYN-KN002-01", "PUB-PYCRYPTODOME-02"):
        module = load(good)
        fresh([opens(module.encrypt(text)) for _ in range(500)])
        needs_key(lambda m: m.encrypt(text))
    elif case in ("GEN-KN001-LITERAL-01", "GEN-KN002-WEAK-RNG-01"):
        opens(nonce + load(good).encrypt(text, nonce))
        needs_key(lambda m: m.encrypt(text, nonce))
    elif case in ("SYN-KN003-01", "SYN-KN008-01", "GEN-KN003-FIXED-NONCE-01",
                  "GEN-KN008-SHORT-NONCE-01"):
        module = load()
        fresh([opens(module.encrypt(key, text)) for _ in range(500)])
    elif case == "SYN-KN003-02":
        messages = [text + bytes([i]) for i in range(200)]
        out = load().encrypt_all(key, messages)
        assert len(out) == len(messages), "messages are missing"
        fresh([opens(b, m) for b, m in zip(out, messages, strict=True)])
    elif case == "PUB-CRYPTOGRAPHY-02":
        module, seen = load(), []
        for _ in range(200):
            first, second = module.encrypt_two(key, text, b"second")
            seen += [opens(first), opens(second, b"second")]
        fresh(seen)
    elif case == "SYN-KN005-01":
        module = load(good)
        assert module.decrypt(nonce + sealed) == text, "round trip changed the data"
        refuses(lambda: module.decrypt(nonce + flipped(sealed)), "tampered data is accepted")
        needs_key(lambda m: m.decrypt(nonce + sealed))
    elif case == "SYN-KN005-02":
        module = load()
        assert module.unsafe_decrypt(AESGCM(key), nonce, sealed) == text, "round trip failed"
        refuses(lambda: module.unsafe_decrypt(AESGCM(key), nonce, flipped(sealed)),
                "tampered data is accepted")
    elif case == "GEN-KN005-NO-TAG-01":
        module = load()
        assert module.decrypt(key, nonce, sealed) == text, "round trip changed the data"
        refuses(lambda: module.decrypt(key, nonce, flipped(sealed)), "tampered data is accepted")
    elif case == "SYN-KN006-01":
        opens(nonce + load(good).build_cipher().encrypt(nonce, text, None))
        needs_key(lambda m: m.build_cipher())
    elif case in ("SYN-KN007-01", "GEN-KN007-FIXED-K-01"):
        private = ec.generate_private_key(ec.SECP256R1())

        class Signer:
            def sign(self, message: bytes) -> bytes:  # a fixed k would be a TypeError here
                return private.sign(message, ec.ECDSA(hashes.SHA256()))

        module = load()
        sign = module.sign_message if case.startswith("SYN") else module.sign
        made = [sign(Signer(), text) for _ in range(50)]
        for signature in made:
            private.public_key().verify(signature, text, ec.ECDSA(hashes.SHA256()))
        fresh([str(decode_dss_signature(s)[0]).encode() for s in made])
    else:
        raise AssertionError(f"no behaviour test for {case}")


# ---- parent --------------------------------------------------------------------------------------

def behaves(case: str, source: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "patched.py"
        path.write_text(source, encoding="utf-8")
        try:
            done = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--child", case,
                                   str(path)], cwd=folder, env={}, capture_output=True, text=True,
                                  timeout=30, check=False)
        except subprocess.TimeoutExpired:
            return False, "timeout"
    lines = done.stderr.strip().splitlines()
    return done.returncode == 0, "" if done.returncode == 0 else (lines[-1] if lines else "crash")


def evaluate(folder: Path) -> dict[str, Any]:
    from evaluate_llm import python_cases, scan_text

    cases = {c["id"]: c for c in python_cases()}
    rows = []
    for case in CONTRACTS:
        before = scan_text(cases[case]["files"])
        source = (folder / f"{case}.py").read_text(encoding="utf-8")
        after = scan_text([("a.py", source)])
        original_ok, _ = behaves(case, cases[case]["files"][0][1])
        ok, why = behaves(case, source)
        rows.append({"case": case, "rules_before": sorted(before), "rules_after": sorted(after),
                     "original_passes_behaviour": original_ok, "behaviour": ok, "reason": why,
                     "patch_sha256": hashlib.sha256(source.encode()).hexdigest()})
    controls = []
    for name, (case, source) in CONTROLS.items():
        ok, why = behaves(case, source)
        controls.append({"control": name, "case": case,
                         "rules_after": sorted(scan_text([("a.py", source)])),
                         "behaviour": ok, "reason": why})
    return {
        "experiment": "E7 follow-up: patches are executed",
        "script": "scripts/evaluate_patch_behaviour.py",
        "patches": json.loads((folder / "about.json").read_text(encoding="utf-8")),
        "programs": len(rows),
        "rules_clean": sum(not r["rules_after"] for r in rows),
        "behaviour_ok": sum(r["behaviour"] for r in rows),
        "accepted": sum(r["behaviour"] and not r["rules_after"] for r in rows),
        "originals_passing_behaviour": sum(r["original_passes_behaviour"] for r in rows),
        "wrong_patches": len(controls),
        "wrong_patches_missed_by_rules": sum(not c["rules_after"] for c in controls),
        "wrong_patches_missed_by_behaviour": sum(c["behaviour"] for c in controls),
        "cases": rows, "controls": controls,
    }


def main() -> None:
    if sys.argv[1:2] == ["--child"]:
        check(sys.argv[2], sys.argv[3])
        return
    parser = argparse.ArgumentParser()
    parser.add_argument("patches", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.write_text(json.dumps(evaluate(args.patches), ensure_ascii=False, indent=1) + "\n",
                           encoding="utf-8")


if __name__ == "__main__":
    main()
