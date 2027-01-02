"""The application behind nginx: a small account API with one injected cryptographic mistake.

    python app.py none|jwt_none|fixed_nonce|raw_key

Encryption and signing are done by the `cryptography` library; the mistake is in how it is used.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FLAW = sys.argv[1] if len(sys.argv) > 1 else "none"
DATA_KEY = AESGCM.generate_key(bit_length=256)
SIGNING_KEY = os.urandom(32)
STORED_NONCE = os.urandom(12)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def token() -> str:
    algorithm = "none" if FLAW == "jwt_none" else "HS256"
    head = b64(json.dumps({"alg": algorithm, "typ": "JWT"}).encode())
    body = b64(json.dumps({"sub": "user-417", "role": "customer", "exp": 1893456000}).encode())
    signature = b"" if algorithm == "none" else hmac.new(
        SIGNING_KEY, f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{b64(signature)}"


def record(number: int) -> dict:
    nonce = STORED_NONCE if FLAW == "fixed_nonce" else os.urandom(12)
    plain = json.dumps({"account": 1000 + number, "balance": 250 * number + 17}).encode()
    return {"key_id": "records-2027", "algorithm": "AES-256-GCM",
            "nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(AESGCM(DATA_KEY).encrypt(nonce, plain, None)).decode()}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        if self.path == "/login":
            body = {"token": token()}
        elif self.path == "/records":
            body = {"items": [record(n) for n in range(1, 4)]}
        elif self.path == "/session-key":
            if FLAW == "raw_key":
                body = {"key_id": "records-2027", "key": base64.b64encode(DATA_KEY).decode()}
            else:
                body = {"key_id": "records-2027", "status": "active"}
        else:
            body = {"status": "ok", "path": self.path}
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args) -> None:
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 9000), Handler).serve_forever()
