"""Run Pinterest SnapPass, unmodified, behind nginx and collect one evidence package from it.

    python lab/realapp/snappass_run.py VENV OUTDIR [--sdist DIR]

VENV is a separate virtualenv holding the released wheel (`pip install --only-binary :all:
snappass==1.6.2 gunicorn "setuptools<81" requests fakeredis pytest`); nothing of SnapPass is kept
in this repository. Everything is real: nginx terminates TLS, gunicorn runs the application, Redis
stores the tokens, a raw socket on the loopback interface records the traffic of all three hops, and
the client writes a TLS key log. The services are started, used, stopped and started again. The
only addition is the telemetry recorder, attached in gunicorn's `post_worker_init` hook.

The recorder reads the IV from the token that `snappass.main.encrypt` returns: from cryptography 51
on, `Fernet` is written in Rust and a hook on its Python internals is never called. The sdist has
no `tests.py`, so the test report is empty and the assessment has to say so.

Needs Linux, root (raw socket), nginx and redis-server. All values are lab values.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import dpkt

ROOT = Path(__file__).resolve().parents[2]
TLS, APP, REDIS = 18443, 18000, 16379
VERSION = "1.6.2"

GUNICORN = '''
import importlib.util, os
bind = "127.0.0.1:{app}"
workers = 2
spec = importlib.util.spec_from_file_location("recorder", {recorder!r})
recorder_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recorder_module)
recorder = recorder_module.NonceRecorder({telemetry!r}, "snappass", device="lab-host",
                                         provider="os.urandom")

def post_worker_init(worker):
    import base64, hashlib, hmac
    import snappass.main as application
    inner = application.encrypt
    def recorded(password):
        token, key = inner(password)
        iv = base64.urlsafe_b64decode(token)[9:25]  # Fernet: version 1, time 8, IV 16
        key_id = hmac.new(os.environ["KNG_TELEMETRY_KEY"].encode(), key, hashlib.sha256)
        recorder.record("encrypt", iv, key_id.hexdigest(), "AES-128-CBC")
        return token, key
    application.encrypt = recorded
'''

NGINX = '''daemon off;
worker_processes 1;
pid {tmp}/nginx.pid;
error_log {tmp}/nginx-error.log;
events {{ worker_connections 64; }}
http {{
  access_log {tmp}/access.log;
  client_body_temp_path {tmp}/body; proxy_temp_path {tmp}/proxy; fastcgi_temp_path {tmp}/f;
  uwsgi_temp_path {tmp}/u; scgi_temp_path {tmp}/s;
  server {{
    listen 127.0.0.1:{tls} ssl;
    server_name localhost;
    ssl_certificate {tmp}/cert.pem;
    ssl_certificate_key {tmp}/key.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256;
    add_header Strict-Transport-Security "max-age=31536000" always;
    location / {{ proxy_pass http://127.0.0.1:{app}; proxy_set_header Host $host:{tls}; }}
  }}
}}
'''

CLIENT = '''
import json, re, sys, html, requests
base, ca, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
for number in range(count):
    session = requests.Session(); session.verify = ca; session.trust_env = False
    secret = f"lab password {number}"
    page = session.post(base, data={"password": secret, "ttl": "hour"})
    link = re.search(r'value="(https://[^"]+)"', page.text).group(1)
    assert session.get(link).status_code == 200
    assert secret in html.unescape(session.post(link).text)
    assert session.post(link).status_code == 404
print("ok")
'''


class Sniffer(threading.Thread):
    """Record what really crosses the loopback interface on the service ports."""

    def __init__(self, path: Path, ports: frozenset[int] = frozenset({TLS, APP, REDIS})) -> None:
        super().__init__(daemon=True)
        self.ports = ports
        self.path, self.running, self.frames = path, True, 0
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
        self.sock.bind(("lo", 0))
        self.sock.settimeout(0.2)

    def run(self) -> None:
        with self.path.open("wb") as handle:
            writer = dpkt.pcap.Writer(handle, snaplen=262144)
            while self.running:
                try:
                    frame, address = self.sock.recvfrom(262144)
                except TimeoutError:
                    continue
                if address[2] == socket.PACKET_OUTGOING:  # loopback shows every frame twice
                    continue
                packet = dpkt.ethernet.Ethernet(frame)
                tcp = getattr(packet.data, "data", None)
                if isinstance(tcp, dpkt.tcp.TCP) and {tcp.sport, tcp.dport} & self.ports:
                    writer.writepkt(frame, time.time())
                    self.frames += 1

    def stop(self) -> None:
        time.sleep(0.5)
        self.running = False
        self.join()
        self.sock.close()


def wait_port(port: int) -> None:
    for _ in range(100):
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise RuntimeError(f"port {port} did not open")


def one_run(tmp: Path, venv: Path, out: Path, env: dict[str, str], secrets_sent: int) -> None:
    out.mkdir(parents=True)
    redis = subprocess.Popen(["redis-server", "--port", str(REDIS), "--bind", "127.0.0.1",
                              "--save", "", "--dir", str(tmp)], stdout=subprocess.DEVNULL)
    wait_port(REDIS)
    app = subprocess.Popen([venv / "bin/gunicorn", "-c", tmp / "gunicorn.conf.py",
                            "snappass.main:app"], env=env, cwd=tmp,
                           stderr=(tmp / "gunicorn.log").open("ab"))
    nginx = subprocess.Popen(["nginx", "-c", tmp / "nginx.conf", "-p", tmp],
                             stderr=subprocess.DEVNULL)
    try:
        wait_port(APP)
        wait_port(TLS)
        sniffer = Sniffer(out / "loopback.pcap")
        sniffer.start()
        subprocess.run([venv / "bin/python", tmp / "client.py", f"https://localhost:{TLS}/",
                        tmp / "cert.pem", str(secrets_sent)], check=True,
                       env={**env, "SSLKEYLOGFILE": str(out / "sslkeylog.txt")})
        sniffer.stop()
        print(out.name, sniffer.frames, "frames")
    finally:
        for process in (nginx, app, redis):  # only what this function started
            process.terminate()
            process.wait(timeout=20)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("venv", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--sdist", type=Path, help="unpacked sdist, to run the project's tests")
    parser.add_argument("--secrets", type=int, default=40, help="secrets shared per run")
    args = parser.parse_args()
    venv, out = args.venv.resolve(), args.out.resolve()
    tmp = out.parent / (out.name + "-work")
    for folder in (out, tmp):
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True)
    tmp.chmod(0o755)
    (out / "telemetry").mkdir()
    telemetry = out / "telemetry" / "snappass.jsonl"
    names = {"app": APP, "tls": TLS, "tmp": tmp, "telemetry": str(telemetry),
             "recorder": str(ROOT / "src/keynonce_guard/recorder.py")}
    (tmp / "gunicorn.conf.py").write_text(GUNICORN.format(**names))
    (tmp / "nginx.conf").write_text(NGINX.format(**names))
    (tmp / "client.py").write_text(CLIENT)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "30",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", tmp / "key.pem", "-out", tmp / "cert.pem"],
                   check=True, stderr=subprocess.DEVNULL)
    env = {"PATH": os.environ["PATH"], "REDIS_PORT": str(REDIS), "HOME": str(tmp),
           "KNG_TELEMETRY_KEY": secrets.token_hex(32), "PYTHONWARNINGS": "ignore"}
    one_run(tmp, venv, out / "run1", env, args.secrets)
    one_run(tmp, venv, out / "run2", env, args.secrets)

    package = next(venv.glob("lib/python*/site-packages/snappass"))
    for item in package.glob("*.py"):
        (out / "src/snappass").mkdir(parents=True, exist_ok=True)
        shutil.copy(item, out / "src/snappass" / item.name)
    frozen = subprocess.run([venv / "bin/python", "-m", "pip", "freeze"], capture_output=True,
                            text=True, check=True).stdout
    runtime = r"(?i)^(blinker|cffi|click|cryptography|flask|gunicorn|itsdangerous|jinja2|" \
              r"markupsafe|pycparser|redis|snappass|werkzeug|packaging)=="
    (out / "requirements.txt").write_text(
        "".join(x + "\n" for x in frozen.splitlines() if re.match(runtime, x)))
    (out / "config").mkdir()
    shutil.copy(tmp / "nginx.conf", out / "config/nginx.conf")
    if args.sdist:
        (out / "reports").mkdir()
        subprocess.run([venv / "bin/python", "-m", "pytest", "-q", "tests.py",
                        f"--junitxml={out / 'reports/snappass-tests.xml'}"], cwd=args.sdist,
                       env={**env, "MOCK_REDIS": "1", "NO_SSL": "True"}, check=False)
    digest = hashlib.sha1((out / "src/snappass/main.py").read_bytes()).hexdigest()
    (out / "target.yaml").write_text(
        f"name: snappass\nversion: {VERSION}\ncommit: {digest}\nenvironment: lab\n"
        "authorized_by: Project team, own lab deployment\nexpires_at: 2030-12-31\n")


if __name__ == "__main__":
    sys.exit(main())
