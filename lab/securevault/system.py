"""SecureVault lab: client, application server and KMS with injectable key/nonce flaws.

This code is project-owned and runs only from scripts/generate_pcap_corpus.py. It is never
reachable from the scanner and never executes uploaded content.
"""

from __future__ import annotations

import base64
import json
import os
import random
import ssl
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import dh, ec, rsa, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import aes_key_wrap
from cryptography.x509.oid import NameOID

from .net import Capture, PlainChannel, TcpConnection, TlsChannel

CLIENT_IP = "10.20.0.10"
APP_IP = "10.20.0.20"
KMS_IP = "10.20.0.30"
# RFC 2409 Oakley Group 2 (1024-bit MODP) — deliberately weak, public constant.
MODP1024_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A0879"
    "8E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B"
    "0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF",
    16,
)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


@dataclass
class Profile:
    """Flags that inject exactly one class of flaw each; all False = hardened system."""

    name: str
    transport: str = "tls13"  # tls13 | plain
    kms_transport: str = "tls13"
    fixed_nonce: bool = False
    counter_nonce: bool = False  # counter nonces restart from 0 on each process start
    time_nonce: bool = False
    short_nonce: bool = False
    static_server_ecdh: bool = False
    weak_ffdh: bool = False
    kms_raw_key: bool = False
    ecb: bool = False
    cbc_padding_oracle: bool = False
    expired_key_use: bool = False
    tls_cert: str = "ecdsa"  # ecdsa | rsa1024_expired
    tls_mode: str = "tls13"  # tls13 | tls12_ecdhe | tls12_static_rsa | tls12_dhe1024
    expected_rules: list[str] = field(default_factory=list)


class Certs:
    def __init__(self, workdir: Path, base: datetime) -> None:
        self.workdir = workdir
        self.base = base
        self.files: dict[str, tuple[Path, Path]] = {}

    def get(self, kind: str) -> tuple[Path, Path]:
        if kind in self.files:
            return self.files[kind]
        if kind == "ecdsa":
            key = ec.generate_private_key(ec.SECP256R1())
            algorithm, start, end = hashes.SHA256(), self.base - timedelta(days=30), \
                self.base + timedelta(days=365)
        else:
            key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
            algorithm, start, end = hashes.SHA256(), self.base - timedelta(days=800), \
                self.base - timedelta(days=400)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "securevault.lab")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(start)
            .not_valid_after(end)
            .sign(key, algorithm)
        )
        cert_path = self.workdir / f"{kind}.crt"
        key_path = self.workdir / f"{kind}.key"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        self.files[kind] = (cert_path, key_path)
        return self.files[kind]


def http_request(method: str, path: str, body: dict | None, host: str) -> bytes:
    payload = json.dumps(body, separators=(",", ":")).encode() if body is not None else b""
    head = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n"
    head += f"Content-Length: {len(payload)}\r\nConnection: keep-alive\r\n\r\n"
    return head.encode() + payload


def http_response(status: int, body: dict) -> bytes:
    payload = json.dumps(body, separators=(",", ":")).encode()
    reason = {200: "OK", 201: "Created", 400: "Bad Request", 403: "Forbidden"}.get(status, "OK")
    head = f"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n"
    head += f"Content-Length: {len(payload)}\r\n\r\n"
    return head.encode() + payload


def parse_request(raw: bytes) -> tuple[str, str, dict]:
    head, _, body = raw.partition(b"\r\n\r\n")
    method, path, _ = head.split(b"\r\n", 1)[0].decode().split(" ", 2)
    return method, path, json.loads(body) if body else {}


def parse_response(raw: bytes) -> dict:
    return json.loads(raw.partition(b"\r\n\r\n")[2] or b"{}")


class SecureVaultLab:
    def __init__(self, profile: Profile, seed: int, start: datetime, workdir: Path) -> None:
        self.p = profile
        self.rng = random.Random(seed)
        self.start = start
        self.keylog = workdir / "sslkeylog.txt"
        self.certs = Certs(workdir, start)
        self.port = 40000 + self.rng.randrange(1000)
        self.sessions: dict[str, bytes] = {}
        self.server_static = x25519.X25519PrivateKey.generate()
        self.counter = 0
        self.kms_store: dict[str, dict] = {}

    # ---------------------------------------------------------------- transport
    def _contexts(self) -> tuple[ssl.SSLContext, ssl.SSLContext]:
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.check_hostname = False
        client.verify_mode = ssl.CERT_NONE
        client.keylog_filename = str(self.keylog)
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        mode = self.p.tls_mode
        if self.p.tls_cert != "ecdsa":
            cert, key = self.certs.get(self.p.tls_cert)
        elif mode in ("tls12_static_rsa", "tls12_dhe1024"):
            cert, key = self._rsa2048()
        else:
            cert, key = self.certs.get("ecdsa")
        if self.p.tls_cert != "ecdsa" or mode != "tls13":
            for ctx in (client, server):
                ctx.set_ciphers("ALL:@SECLEVEL=0")
        if mode != "tls13":
            for ctx in (client, server):
                ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            ciphers = {
                "tls12_ecdhe": "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256",
                "tls12_static_rsa": "AES128-GCM-SHA256",
                "tls12_dhe1024": "DHE-RSA-AES128-GCM-SHA256",
            }[mode]
            server.set_ciphers(ciphers + ":@SECLEVEL=0")
            if mode == "tls12_dhe1024":
                dh_path = self.keylog.parent / "dh1024.pem"
                numbers = dh.DHParameterNumbers(MODP1024_P, 2)
                dh_path.write_bytes(
                    numbers.parameters().parameter_bytes(
                        serialization.Encoding.PEM, serialization.ParameterFormat.PKCS3
                    )
                )
                server.load_dh_params(str(dh_path))
        server.load_cert_chain(str(cert), str(key))
        return client, server

    def _rsa2048(self) -> tuple[Path, Path]:
        if "rsa2048" not in self.certs.files:
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "securevault.lab")])
            cert = (
                x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(self.start - timedelta(days=30))
                .not_valid_after(self.start + timedelta(days=365))
                .sign(key, hashes.SHA256())
            )
            cert_path = self.certs.workdir / "rsa2048.crt"
            key_path = self.certs.workdir / "rsa2048.key"
            cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            key_path.write_bytes(key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))
            self.certs.files["rsa2048"] = (cert_path, key_path)
        return self.certs.files["rsa2048"]

    def _channel(self, capture: Capture, server_ip: str, port: int, transport: str):
        self.port += 1
        conn = TcpConnection(capture, CLIENT_IP if server_ip == APP_IP else APP_IP, self.port,
                             server_ip, port, self.rng.getrandbits(32))
        if transport == "plain":
            return PlainChannel(conn)
        client, server = self._contexts()
        return TlsChannel(conn, client, server)

    def _call(self, channel, method: str, path: str, body: dict | None, handler) -> dict:
        def serve(raw: bytes) -> bytes:
            m, p, b = parse_request(raw)
            status, payload = handler(m, p, b)
            return http_response(status, payload)

        host = "app.securevault.lab" if handler == self._app else "kms.securevault.lab"
        response = channel.exchange(http_request(method, path, body, host), serve)
        return parse_response(response)

    # ---------------------------------------------------------------- servers
    def _app(self, method: str, path: str, body: dict) -> tuple[int, dict]:
        if path == "/api/v1/kx":
            if self.p.weak_ffdh:
                private = self.rng.getrandbits(160)
                public = pow(2, private, MODP1024_P)
                shared = pow(int(body["client_pub"], 16), private, MODP1024_P)
                secret = shared.to_bytes(128, "big")
                server_pub = format(public, "x")
            else:
                key = self.server_static if self.p.static_server_ecdh else \
                    x25519.X25519PrivateKey.generate()
                peer = x25519.X25519PublicKey.from_public_bytes(
                    base64.b64decode(body["client_pub"]))
                secret = key.exchange(peer)
                server_pub = b64(key.public_key().public_bytes(
                    serialization.Encoding.Raw, serialization.PublicFormat.Raw))
            key_id = f"sess-{self.rng.getrandbits(48):012x}"
            self.sessions[key_id] = HKDF(hashes.SHA256(), 32, None, b"securevault-v1").derive(
                secret)
            return 200, {"key_id": key_id, "server_pub": server_pub}
        if path == "/api/v1/messages":
            return 201, {"message_id": f"m-{self.rng.getrandbits(32):08x}", "stored": True}
        if path == "/api/v1/messages/decrypt":
            return self._decrypt(body)
        return 400, {"error": "unknown_route"}

    def _decrypt(self, body: dict) -> tuple[int, dict]:
        key = self.sessions[body["key_id"]]
        if body["alg"] == "AES-256-CBC-HMAC":
            iv, ct = base64.b64decode(body["iv"]), base64.b64decode(body["ciphertext"])
            decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
            padded = decryptor.update(ct) + decryptor.finalize()
            unpadder = padding.PKCS7(128).unpadder()
            try:
                unpadder.update(padded) + unpadder.finalize()
            except ValueError:
                return 400, {"error": "bad_padding"}
            mac = HMAC(key, hashes.SHA256())
            mac.update(iv + ct)
            try:
                mac.verify(base64.b64decode(body["mac"]))
            except Exception:  # noqa: BLE001 - lab oracle intentionally distinguishes
                return 403, {"error": "mac_mismatch"}
            return 200, {"status": "ok"}
        if body["alg"] == "AES-256-ECB":
            return 200, {"status": "ok"}
        try:
            AESGCM(key).decrypt(base64.b64decode(body["nonce"]),
                                base64.b64decode(body["ciphertext"]), None)
        except Exception:  # noqa: BLE001
            return 400, {"error": "decryption_failed"}
        return 200, {"status": "ok"}

    def _kms(self, method: str, path: str, body: dict) -> tuple[int, dict]:
        if method == "POST" and path == "/kms/v1/keys":
            self.kms_store[body["key_id"]] = body
            return 201, {"key_id": body["key_id"], "state": "enabled",
                         "expires_at": body.get("expires_at")}
        if method == "GET" and path.startswith("/kms/v1/keys/"):
            return 200, self.kms_store.get(path.rsplit("/", 1)[-1], {})
        if path.endswith("/rotate"):
            return 200, {"key_id": path.split("/")[-2], "rotated": True}
        return 400, {"error": "unknown_route"}

    # ---------------------------------------------------------------- client actions
    def key_exchange(self, capture: Capture) -> str:
        channel = self._channel(capture, APP_IP, 8443 if self.p.transport != "plain" else 8080,
                                self.p.transport)
        if self.p.weak_ffdh:
            private = self.rng.getrandbits(160)
            body = {"group": "modp1024", "p": format(MODP1024_P, "x"), "g": 2,
                    "client_pub": format(pow(2, private, MODP1024_P), "x")}
        else:
            key = x25519.X25519PrivateKey.generate()
            body = {"group": "x25519", "client_pub": b64(key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw))}
        result = self._call(channel, "POST", "/api/v1/kx", body, self._app)
        channel.close()
        return result["key_id"]

    def _nonce(self, capture: Capture) -> bytes:
        if self.p.fixed_nonce:
            return b"\x00" * 4 + b"SVNONCE!"
        if self.p.counter_nonce:
            self.counter += 1
            return self.counter.to_bytes(12, "big")
        if self.p.time_nonce:
            return int(capture.clock).to_bytes(4, "big") + self.rng.getrandbits(32).to_bytes(
                4, "big") + b"\x00" * 4
        if self.p.short_nonce:
            return os.urandom(8)
        return os.urandom(12)

    def send_messages(self, capture: Capture, key_id: str, count: int,
                      decrypt_back: bool = True) -> None:
        channel = self._channel(capture, APP_IP, 8443 if self.p.transport != "plain" else 8080,
                                self.p.transport)
        key = self.sessions[key_id]
        for index in range(count):
            plaintext = json.dumps(
                {"order": index, "amount": 100 + index, "at": round(capture.clock, 3)}
            ).encode()
            if self.p.ecb:
                block = b"ACCOUNT=0001234;" * 2 + plaintext
                padder = padding.PKCS7(128).padder()
                data = padder.update(block) + padder.finalize()
                enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
                body = {"key_id": key_id, "alg": "AES-256-ECB",
                        "ciphertext": b64(enc.update(data) + enc.finalize())}
            elif self.p.cbc_padding_oracle:
                iv = os.urandom(16)
                padder = padding.PKCS7(128).padder()
                data = padder.update(plaintext) + padder.finalize()
                enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
                ct = enc.update(data) + enc.finalize()
                mac = HMAC(key, hashes.SHA256())
                mac.update(iv + ct)
                body = {"key_id": key_id, "alg": "AES-256-CBC-HMAC", "iv": b64(iv),
                        "ciphertext": b64(ct), "mac": b64(mac.finalize())}
            else:
                nonce = self._nonce(capture)
                cipher = AESGCM(key)
                if len(nonce) != 12:
                    ct = AESGCM(key).encrypt(nonce.ljust(12, b"\x00"), plaintext, None)
                else:
                    ct = cipher.encrypt(nonce, plaintext, None)
                body = {"key_id": key_id, "alg": "AES-256-GCM", "nonce": b64(nonce),
                        "ciphertext": b64(ct)}
            capture.tick(0.5)
            self._call(channel, "POST", "/api/v1/messages", body, self._app)
            if decrypt_back:
                self._call(channel, "POST", "/api/v1/messages/decrypt", body, self._app)
        channel.close()

    def padding_oracle_probe(self, capture: Capture, key_id: str) -> None:
        """Lab attacker replays tampered CBC messages (recorded so the oracle is visible)."""
        channel = self._channel(capture, APP_IP, 8443 if self.p.transport != "plain" else 8080,
                                self.p.transport)
        key = self.sessions[key_id]
        iv = os.urandom(16)
        padder = padding.PKCS7(128).padder()
        data = padder.update(b"transfer=1000") + padder.finalize()
        enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        ct = enc.update(data) + enc.finalize()
        for guess in range(6):
            # Even probes corrupt only the MAC (valid padding), odd probes flip the last IV
            # byte (invalid padding): the server's distinct answers form the oracle.
            forged_iv = iv if guess % 2 == 0 else iv[:15] + bytes([iv[15] ^ (0x10 + guess)])
            body = {"key_id": key_id, "alg": "AES-256-CBC-HMAC", "iv": b64(forged_iv),
                    "ciphertext": b64(ct), "mac": b64(bytes([guess]) * 32)}
            self._call(channel, "POST", "/api/v1/messages/decrypt", body, self._app)
        channel.close()

    def kms_store_key(self, capture: Capture, key_id: str) -> None:
        channel = self._channel(capture, KMS_IP, 9443 if self.p.kms_transport != "plain" else
                                9000, self.p.kms_transport)
        data_key = self.sessions[key_id]
        now = datetime.fromtimestamp(capture.clock, UTC)
        expires = now + (timedelta(seconds=60) if self.p.expired_key_use else timedelta(days=90))
        body = {"key_id": key_id, "created_at": now.isoformat(), "expires_at": expires.isoformat()}
        if self.p.kms_raw_key:
            body["key"] = b64(data_key)
        else:
            kek = HKDF(hashes.SHA256(), 32, None, b"lab-kek").derive(b"lab-kms-root")
            body["wrapped_key"] = b64(aes_key_wrap(kek, data_key))
            body["wrap_alg"] = "AES-KW"
        self._call(channel, "POST", "/kms/v1/keys", body, self._kms)
        self._call(channel, "GET", f"/kms/v1/keys/{key_id}", None, self._kms)
        channel.close()


def new_workdir() -> Path:
    return Path(tempfile.mkdtemp(prefix="securevault-lab-"))
