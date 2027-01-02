"""Run OpenStack Barbican, unmodified, with HashiCorp Vault and collect one evidence package.

    python lab/realapp/barbican_run.py VENV VAULT_BINARY OUTDIR [--tls]

VENV is a separate virtualenv holding the released wheels (`pip install --only-binary :all:
barbican==23.0.0 gunicorn hvac pymysql pytest testtools oslotest webtest pykmip`); VAULT_BINARY comes from releases.hashicorp.com, checked
against its SHA256SUMS. Nothing of either is kept in this repository.

Barbican is a key manager. It keeps the secrets of project A itself (software store, Fernet) and
hands those of project B to Vault (KV version 2, AppRole with a policy for one path). Its database
is MariaDB, as OpenStack is usually deployed; nginx terminates TLS in front of it. The link to Vault uses `http`, which is Barbican's default
`vault_url`. All services are started, used, stopped and started again. The package holds the
traffic of the four hops, the TLS key log, the nonce telemetry, Vault's own audit log, Barbican's
own list of keys and the results of `barbican_checks.py`.

With --tls the two inner links (nginx to Barbican, Barbican to Vault) use TLS as well: the same
system after the fix, for the retest.

After the package is closed an administrator token, which the baseline does not know, reads every
secret in Vault; that part of the audit log goes to OUTDIR-intrusion.

Keystone is not part of the lab: the production pipeline runs without its `authtoken` filter, and the
client sends the headers that this filter would add. Needs Linux, root (raw socket), nginx and MariaDB. All values are lab values.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from snappass_run import NGINX, ROOT, Sniffer, wait_port

TLS, APP, VAULT, SQL = 19443, 19311, 18200, 15432
VERSION = "23.0.0"
ROLE = "barbican"

GUNICORN = '''
import importlib.util, os
bind = "127.0.0.1:{app}"
workers = 2
spec = importlib.util.spec_from_file_location("recorder", {recorder!r})
recorder_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recorder_module)
recorder = recorder_module.NonceRecorder({telemetry!r}, "barbican", device="lab-host",
                                         provider="os.urandom")

def post_worker_init(worker):
    import base64, hashlib, hmac
    from barbican.plugin.crypto.simple_crypto import SimpleCryptoPlugin
    inner = SimpleCryptoPlugin.encrypt
    def recorded(self, encrypt_dto, kek_meta_dto, project_id):
        result = inner(self, encrypt_dto, kek_meta_dto, project_id)
        iv = base64.urlsafe_b64decode(result.cypher_text)[9:25]  # version 1, time 8, IV 16
        key = self._get_kek(kek_meta_dto)
        key_id = hmac.new(os.environ["KNG_TELEMETRY_KEY"].encode(), key, hashlib.sha256)
        recorder.record("encrypt", iv, key_id.hexdigest(), "AES-128-CBC")
        return result
    SimpleCryptoPlugin.encrypt = recorded
'''

BARBICAN = '''[DEFAULT]
host_href = https://localhost:{tls}
log_file = {tmp}/barbican.log
[database]
connection = mysql+pymysql://barbican:{sql_password}@127.0.0.1:{sql}/barbican?charset=utf8mb4
[secretstore]
enable_multiple_secret_stores = True
stores_lookup_suffix = software, vault
[secretstore:software]
secret_store_plugin = store_crypto
crypto_plugin = simple_crypto
global_default = True
[secretstore:vault]
secret_store_plugin = vault_plugin
[simple_crypto_plugin]
kek = {kek}
[vault_plugin]
approle_role_id = {role_id}
approle_secret_id = {secret_id}
kv_mountpoint = secret
vault_url = {vault_url}
'''

VAULT_CONFIG = '''storage "file" {{ path = "{tmp}/vault-data" }}
listener "tcp" {{
  address = "127.0.0.1:{vault}"
  {listener}
}}
disable_mlock = true
api_addr = "{vault_url}"
'''

CLIENT = '''
import base64, json, os, sys, requests
base, ca, count, run, state = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]
session = requests.Session(); session.verify = ca; session.trust_env = False
def call(project, method, path, status, **kw):
    head = {"X-Project-Id": project, "X-User-Id": "lab-client", "X-Roles": "admin,manager,member,reader",
            "X-Identity-Status": "Confirmed"}
    head |= kw.pop("headers", {})
    url = path if path.startswith("https://") else base + path
    reply = session.request(method, url, headers=head, timeout=60, **kw)
    assert reply.status_code == status, (method, path, reply.status_code, reply.text[:300])
    return reply
if run == "run1":
    stores = call("project-b", "GET", "/v1/secret-stores", 200).json()["secret_stores"]
    vault = next(s for s in stores if s["secret_store_plugin"] == "vault_plugin")
    call("project-b", "POST", vault["secret_store_ref"] + "/preferred", 204)
saved = []
for number in range(count):
    for project in ("project-a", "project-b"):
        text = f"lab secret {run} {project} {number}"
        ref = call(project, "POST", "/v1/secrets", 201, json={
            "name": f"password-{number}", "payload": text,
            "payload_content_type": "text/plain", "secret_type": "passphrase"}).json()["secret_ref"]
        got = call(project, "GET", ref + "/payload", 200, headers={"Accept": "text/plain"}).text
        assert got == text
        if project == "project-a":
            saved.append([ref, text])
    for project in ("project-a", "project-b") if number % 5 == 0 else ():
        key = os.urandom(32)
        ref = call(project, "POST", "/v1/secrets", 201, json={
            "name": f"{run}-data-key-{number}", "algorithm": "aes", "bit_length": 256,
            "mode": "gcm", "secret_type": "symmetric", "expiration": "2027-06-30T00:00:00",
            "payload": base64.b64encode(key).decode(), "payload_content_type":
            "application/octet-stream", "payload_content_encoding": "base64"}).json()["secret_ref"]
        got = call(project, "GET", ref + "/payload", 200,
                   headers={"Accept": "application/octet-stream"}).content
        assert got == key
json.dump(saved, open(state, "w"))
print("ok")
'''


TRUST: list[str] = []  # certificate of Vault when --tls is given


def vault_api(method: str, path: str, token: str = "", body: dict | None = None) -> dict:
    request = urllib.request.Request(
        f"{'https' if TRUST else 'http'}://127.0.0.1:{VAULT}/v1/{path}", method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"X-Vault-Token": token} if token else {})
    handlers: list = [urllib.request.ProxyHandler({})]
    if TRUST:
        handlers.append(urllib.request.HTTPSHandler(
            context=ssl.create_default_context(cafile=TRUST[0])))
    opener = urllib.request.build_opener(*handlers)
    with opener.open(request, timeout=30) as reply:
        text = reply.read()
    return json.loads(text) if text else {}


class Lab:
    def __init__(self, venv: Path, vault: Path, out: Path) -> None:
        self.venv, self.vault, self.out = venv, vault, out
        self.tmp = out.parent / (out.name + "-work")
        self.processes: list[subprocess.Popen] = []
        self.unseal = self.root = ""
        self.sql_password = secrets.token_hex(16)
        self.socket = Path(tempfile.gettempdir()) / f"barbican-lab-{os.getpid()}.sock"
        self.env = {"PATH": f"{venv}/bin:{os.environ['PATH']}", "HOME": str(self.tmp),
                    "KNG_TELEMETRY_KEY": secrets.token_hex(32), "PYTHONWARNINGS": "ignore",
                    "NO_PROXY": "*"}

    def spawn(self, *args: object, log: str) -> None:
        with (self.tmp / log).open("ab") as handle:
            self.processes.append(subprocess.Popen([str(a) for a in args], env=self.env,
                                                   cwd=self.tmp, stdout=handle, stderr=handle))

    def start_vault(self) -> None:
        self.spawn(self.vault, "server", f"-config={self.tmp / 'vault.hcl'}", log="vault.log")
        wait_port(VAULT)
        if not self.root:
            made = vault_api("PUT", "sys/init", body={"secret_shares": 1, "secret_threshold": 1})
            self.unseal, self.root = made["keys"][0], made["root_token"]
        vault_api("PUT", "sys/unseal", body={"key": self.unseal})
        for _ in range(50):  # the active node needs a moment
            try:
                vault_api("GET", "sys/mounts", self.root)
                return
            except OSError:
                time.sleep(0.2)
        raise RuntimeError("Vault did not become active")

    def start_sql(self) -> None:
        folder = self.tmp / "sql"
        first = not folder.exists()
        if first:
            subprocess.run(["mariadb-install-db", "--no-defaults", f"--datadir={folder}",
                            "--user=root", "--auth-root-authentication-method=normal",
                            "--skip-test-db"], check=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        self.spawn("mariadbd", "--no-defaults", f"--datadir={folder}", "--user=root",
                   f"--port={SQL}", "--bind-address=127.0.0.1", f"--socket={self.socket}",
                   "--innodb-use-native-aio=0", log="sql.log")
        wait_port(SQL)
        if first:
            statements = ("create database barbican character set utf8mb4; create user "
                          f"barbican@'127.0.0.1' identified by '{self.sql_password}'; "
                          "grant all on barbican.* to barbican@'127.0.0.1'")
            subprocess.run(["mariadb", "--no-defaults", f"--socket={self.socket}", "-uroot"],
                           input=statements, text=True, check=True)

    def setup_vault(self) -> tuple[str, str]:
        api = vault_api
        api("POST", "sys/mounts/secret", self.root, {"type": "kv", "options": {"version": "2"}})
        api("POST", "sys/auth/approle", self.root, {"type": "approle"})
        rules = "".join(f'path "secret/{kind}/*" {{ capabilities = ["create", "read", "update", '
                        '"delete", "list"] }\n' for kind in ("data", "metadata"))
        api("PUT", "sys/policies/acl/barbican", self.root, {"policy": rules})
        api("POST", f"auth/approle/role/{ROLE}", self.root,
            {"token_policies": "barbican", "token_ttl": "1h"})
        role_id = api("GET", f"auth/approle/role/{ROLE}/role-id", self.root)["data"]["role_id"]
        secret_id = api("POST", f"auth/approle/role/{ROLE}/secret-id", self.root,
                        {})["data"]["secret_id"]
        # last, so that the administrator's own set-up is not in the log of the service
        api("PUT", "sys/audit/file", self.root,
            {"type": "file", "options": {"file_path": str(self.tmp / "audit.log")}})
        return role_id, secret_id

    def start_services(self, name: str) -> None:
        # Python writes the secrets of every TLS session of the service here, in both roles
        self.env["SSLKEYLOGFILE"] = str(self.tmp / f"{name}-keylog.txt")
        self.spawn(self.venv / "bin/gunicorn", "-c", self.tmp / "gunicorn.conf.py",
                   "lab_wsgi:application", log="gunicorn.log")
        self.spawn("nginx", "-c", self.tmp / "nginx.conf", "-p", self.tmp, log="nginx.log")
        wait_port(APP)
        wait_port(TLS)

    def stop(self) -> None:
        while self.processes:  # only what this lab started, last one first
            process = self.processes.pop()
            process.terminate()
            process.wait(timeout=30)

    def run(self, name: str, count: int) -> None:
        folder = self.out / name
        folder.mkdir(parents=True)
        sniffer = Sniffer(folder / "loopback.pcap", frozenset({TLS, APP, VAULT, SQL}))
        sniffer.start()
        subprocess.run([self.venv / "bin/python", self.tmp / "client.py",
                        f"https://localhost:{TLS}", self.tmp / "cert.pem", str(count), name,
                        self.tmp / f"{name}.json"], check=True,
                       env={**self.env, "SSLKEYLOGFILE": str(folder / "sslkeylog.txt")})
        sniffer.stop()
        service = self.tmp / f"{name}-keylog.txt"
        if service.exists():
            shutil.copy(service, folder / "service-sslkeylog.txt")
        print(name, sniffer.frames, "frames")

    def python(self, *args: object, **extra: str) -> None:
        subprocess.run([self.venv / "bin/python", *map(str, args)], check=False, cwd=self.tmp,
                       env={**self.env, **extra})

    def export_keys(self) -> None:
        """What `GET /v1/secrets` returns: metadata only, as an operator would export it."""
        context = ssl.create_default_context(cafile=str(self.tmp / "cert.pem"))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                             urllib.request.HTTPSHandler(context=context))
        request = urllib.request.Request(
            f"https://localhost:{TLS}/v1/secrets?limit=100&secret_type=symmetric",
            headers={"X-Project-Id": "project-a", "X-User-Id": "lab-client", "X-Roles": "admin,manager,member,reader",
                     "X-Identity-Status": "Confirmed"})
        (self.out / "keys").mkdir()
        (self.out / "keys/barbican-secrets.json").write_bytes(opener.open(request).read())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("venv", type=Path)
    parser.add_argument("vault", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--rounds", type=int, default=20, help="rounds per run")
    parser.add_argument("--tls", action="store_true", help="TLS on the inner links too")
    args = parser.parse_args()
    lab = Lab(args.venv.resolve(), args.vault.resolve(), args.out.resolve())
    out, tmp = lab.out, lab.tmp
    intrusion = out.parent / (out.name + "-intrusion")
    for folder in (out, tmp, intrusion):
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True)
    tmp.chmod(0o755)
    (out / "telemetry").mkdir()
    (out / "reports").mkdir()
    names = {"app": APP, "tls": TLS, "vault": VAULT, "tmp": tmp,
             "vault_url": f"{'https' if args.tls else 'http'}://127.0.0.1:{VAULT}",
             "listener": f'tls_cert_file = "{tmp}/cert.pem"\n  tls_key_file = "{tmp}/key.pem"'
             if args.tls else "tls_disable = 1",
             "sql": SQL, "sql_password": lab.sql_password,
             "telemetry": str(out / "telemetry/barbican.jsonl"),
             "recorder": str(ROOT / "src/keynonce_guard/recorder.py")}
    (tmp / "gunicorn.conf.py").write_text(GUNICORN.format(**names))
    (tmp / "nginx.conf").write_text(NGINX.format(**names))
    (tmp / "vault.hcl").write_text(VAULT_CONFIG.format(**names))
    (tmp / "client.py").write_text(CLIENT)
    # what barbican.wsgi.api does, with the paste file of the lab instead of /etc/barbican
    (tmp / "lab_wsgi.py").write_text(
        "from paste import deploy\nimport barbican.api.app\n"
        f"application = deploy.loadapp('config:{tmp}/.barbican/barbican-api-paste.ini')\n")
    shutil.copy(Path(__file__).with_name("barbican_checks.py"), tmp / "barbican_checks.py")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "30",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                    "-keyout", tmp / "key.pem", "-out", tmp / "cert.pem"],
                   check=True, stderr=subprocess.DEVNULL)
    kek = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()
    if args.tls:
        TRUST.append(str(tmp / "cert.pem"))
        with (tmp / "gunicorn.conf.py").open("a") as handle:
            handle.write(f'\ncertfile = "{tmp}/cert.pem"\nkeyfile = "{tmp}/key.pem"\n')
        inner = (tmp / "nginx.conf").read_text().replace(
            "proxy_pass http://", f"proxy_ssl_trusted_certificate {tmp}/cert.pem; "
            "proxy_ssl_verify on; proxy_ssl_name localhost; proxy_pass https://")
        (tmp / "nginx.conf").write_text(inner)
    home = tmp / ".barbican"
    home.mkdir()
    paste = (lab.venv / "etc/barbican/barbican-api-paste.ini").read_text()
    (home / "barbican-api-paste.ini").write_text(
        paste.replace("authtoken context microversion apiapp", "context microversion apiapp"))
    try:
        lab.start_vault()
        lab.start_sql()
        role_id, secret_id = lab.setup_vault()
        (home / "barbican.conf").write_text(BARBICAN.format(
            kek=kek, role_id=role_id, secret_id=secret_id, **names)
            + (f"use_ssl = True\nssl_ca_crt_file = {tmp}/cert.pem\n" if args.tls else ""))
        subprocess.run([lab.venv / "bin/barbican-manage", "db", "upgrade"], env=lab.env, cwd=tmp,
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        lab.start_services("run1")
        lab.run("run1", args.rounds)
        lab.stop()
        shutil.move(tmp / "audit.log", out / "run1/vault-audit.log")
        lab.start_vault()
        lab.start_sql()
        lab.start_services("run2")
        lab.run("run2", args.rounds)
        lab.export_keys()
        lab.python("-m", "pytest", "-q", "-p", "no:cacheprovider", "barbican_checks.py",
                   f"--junitxml={out / 'reports/release-checks.xml'}",
                   LAB_URL=f"https://localhost:{TLS}", LAB_STATE=str(tmp / "run1.json"),
                   LAB_DB=f"{SQL}:{lab.sql_password}", LAB_CA=str(tmp / "cert.pem"))
        lab.python("-m", "pytest", "-q", "-p", "no:cacheprovider", "--pyargs",
                   "barbican.tests.plugin.crypto.test_crypto",
                   f"--junitxml={out / 'reports/barbican-crypto-tests.xml'}")
        shutil.copy(tmp / "audit.log", out / "run2/vault-audit.log")
        size = (tmp / "audit.log").stat().st_size
        paths = ["secret/metadata"]
        names_found = vault_api("LIST", paths[0], lab.root)["data"]["keys"]
        for name in names_found:
            vault_api("GET", f"secret/data/{name}", lab.root)
        with (tmp / "audit.log").open("rb") as handle:
            handle.seek(size)
            (intrusion / "vault-audit.log").write_bytes(handle.read())
        print("intrusion read", len(names_found), "secrets")
    finally:
        lab.stop()

    package = next(lab.venv.glob("lib/python*/site-packages/barbican"))
    for item in package.rglob("*.py"):
        relative = item.relative_to(package)
        if relative.parts[0] not in ("tests", "locale", "hacking"):
            target = out / "src/barbican" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(item, target)
    frozen = subprocess.run([lab.venv / "bin/python", "-m", "pip", "freeze"], capture_output=True,
                            text=True, check=True).stdout
    tools = r"(?i)^(pytest|pluggy|iniconfig|testtools|oslotest|fixtures|requests-mock|pygments|webtest|pykmip|pykcs11)=="
    (out / "requirements.txt").write_text(
        "".join(x + "\n" for x in frozen.splitlines() if "==" in x and not re.match(tools, x)))
    (out / "config").mkdir()
    shutil.copy(tmp / "nginx.conf", out / "config/nginx.conf")
    today = time.strftime("%Y-%m-%d")
    (out / "keys/inventory.yaml").write_text(
        "keys:\n  - key_id: barbican-master-kek\n    owner: Lab operator\n"
        f"    purpose: encrypt\n    algorithm: Fernet\n    state: active\n    created: {today}\n")
    baseline = (f"principals: [\"approle:{ROLE}\"]\nautomation_principals: [\"approle:{ROLE}\"]\n"
                "burst_threshold: 10\nburst_window_seconds: 300\n")
    for folder in (out, intrusion):
        (folder / "baseline.yaml").write_text(baseline)
    digest = hashlib.sha1((out / "src/barbican/plugin/crypto/simple_crypto.py").read_bytes())
    (out / "target.yaml").write_text(
        f"name: barbican\nversion: {VERSION}\ncommit: {digest.hexdigest()}\nenvironment: lab\n"
        "authorized_by: Project team, own lab deployment\nexpires_at: 2030-12-31\ntests:\n"
        "  known_answer: [test_fernet_specification_vector]\n"
        "  tamper_rejected: [test_modified_ciphertext_is_rejected]\n"
        "  restart: [test_secrets_survive_a_restart]\n"
        "  concurrency: [test_parallel_writers_do_not_mix_secrets]\n")


if __name__ == "__main__":
    sys.exit(main())
