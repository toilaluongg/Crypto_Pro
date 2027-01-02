"""Deploy each scenario of scenarios.json on real servers and capture what crosses the wire.

    sudo python lab/testbed/run.py --out corpus/testbed

Needs Linux, root, nginx, sshd, tcpdump, ethtool and iproute2. Two network namespaces joined by a
virtual Ethernet pair (MTU 1500, segmentation offload off) stand for the client and the server, so
that frames look like frames on a network and not like 64 KiB loopback writes. The servers, the
TLS and SSH stacks and the capture tool are the distribution's own; this script only configures
them. Each connection is captured four times at once (whole, cut to 96 bytes, each direction
alone) and once more from after its handshake, so the conditions compare the same traffic.
Certificates and keys are made for the run in a temporary directory and are not kept.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HERE = Path(__file__).resolve().parent
NAME = "api.testbed.internal"
CLIENT, SERVER = ("kng-a", "kng0", "10.77.0.1"), ("kng-b", "kng1", "10.77.0.2")
FILTERS = {"full": ([], ""), "snaplen96": (["-s", "96"], ""),
           "client_only": ([], f"src host {CLIENT[2]}"),
           "server_only": ([], f"src host {SERVER[2]}")}


def sh(*command: str, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(command, check=True, capture_output=True, text=True, **kw)


def inside(namespace: tuple, *command: str) -> list[str]:
    return ["ip", "netns", "exec", namespace[0], *command]


def network() -> None:
    for ns, _, _ in (CLIENT, SERVER):
        subprocess.run(["ip", "netns", "del", ns], check=False, capture_output=True)
        sh("ip", "netns", "add", ns)
    sh("ip", "link", "add", CLIENT[1], "netns", CLIENT[0], "type", "veth", "peer", "name",
       SERVER[1], "netns", SERVER[0])
    for ns, link, address in (CLIENT, SERVER):
        # keeps IPv6 chatter out of the captures; not every kernel allows it from here
        subprocess.run(["ip", "netns", "exec", ns, "sysctl", "-qw",
                        "net.ipv6.conf.all.disable_ipv6=1"], check=False, capture_output=True)
        sh("ip", "-n", ns, "addr", "add", f"{address}/24", "dev", link)
        sh("ip", "-n", ns, "link", "set", link, "up")
        sh("ip", "-n", ns, "link", "set", "lo", "up")
        sh("ip", "netns", "exec", ns, "ethtool", "-K", link, "gso", "off", "tso", "off", "gro", "off")


# ------------------------------------------------------------------ certificates
def _name(common: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])


def _pem(path: Path, *parts: bytes) -> Path:
    path.write_bytes(b"".join(parts))
    return path


def _private(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def certificates(work: Path) -> dict[str, tuple[Path, Path]]:
    now = datetime.now(UTC).replace(microsecond=0)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca = (x509.CertificateBuilder().subject_name(_name("Testbed CA")).issuer_name(
        _name("Testbed CA")).public_key(ca_key.public_key()).serial_number(
        x509.random_serial_number()).not_valid_before(now - timedelta(days=800)).not_valid_after(
        now + timedelta(days=800)).add_extension(x509.BasicConstraints(True, None), True)
          .sign(ca_key, hashes.SHA256()))
    ca_pem = ca.public_bytes(serialization.Encoding.PEM)
    out = {}
    for label, bits, names, start, end in (
            ("good", 2048, NAME, -30, 300), ("rsa1024", 1024, NAME, -30, 300),
            ("expired", 2048, NAME, -400, -35), ("wrong-name", 2048, "intranet.example", -30, 300)):
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        leaf = (x509.CertificateBuilder().subject_name(_name(names)).issuer_name(ca.subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now + timedelta(days=start))
                .not_valid_after(now + timedelta(days=end))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(names)]), False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
                .sign(ca_key, hashes.SHA256()))
        out[label] = (_pem(work / f"{label}.crt", leaf.public_bytes(serialization.Encoding.PEM),
                           ca_pem), _pem(work / f"{label}.key", _private(key)))
    # this library will not sign with SHA-1, the openssl tool still does
    ca_file = _pem(work / "ca.crt", ca_pem)
    ca_key_file = _pem(work / "ca.key", _private(ca_key))
    sh("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={NAME}",
       "-keyout", str(work / "sha1.key"), "-out", str(work / "sha1.csr"))
    (work / "ext").write_text(f"subjectAltName=DNS:{NAME}\nextendedKeyUsage=serverAuth\n")
    sh("openssl", "x509", "-req", "-sha1", "-days", "300", "-in", str(work / "sha1.csr"), "-CA",
       str(ca_file), "-CAkey", str(ca_key_file), "-CAcreateserial", "-extfile", str(work / "ext"),
       "-out", str(work / "sha1.leaf"))
    out["sha1"] = (_pem(work / "sha1.crt", (work / "sha1.leaf").read_bytes(), ca_pem),
                   work / "sha1.key")
    sh("openssl", "dhparam", "-out", str(work / "dh1024.pem"), "1024")
    sh("openssl", "genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", "group:ffdhe2048",
       "-out", str(work / "dh2048.pem"))
    return out


# ------------------------------------------------------------------ servers and capture
def nginx_config(spec: dict, work: Path, certs: dict) -> Path:
    cert, key = certs[spec.get("cert", "good")]
    versions = " ".join(spec.get("versions") or ["TLSv1.2"])
    ciphers = spec.get("ciphers") or "ECDHE-RSA-AES256-GCM-SHA384:@SECLEVEL=0"
    dh = f"ssl_dhparam {work}/dh{spec['dh_bits']}.pem;" if "dh_bits" in spec else ""
    handler = ("proxy_pass http://127.0.0.1:9000; proxy_http_version 1.1;" if spec["kind"] == "app"
               else "default_type application/json; return 200 '{\"status\":\"ok\"}';")
    path = work / "nginx.conf"
    path.write_text(f"""daemon off; user root; pid {work}/nginx.pid; error_log {work}/nginx.log;
events {{}}
http {{ access_log off;
  server {{ listen {SERVER[2]}:443 ssl; server_name {NAME};
    ssl_certificate {cert}; ssl_certificate_key {key};
    ssl_protocols {versions}; ssl_ciphers {ciphers}; ssl_prefer_server_ciphers on; {dh}
    location / {{ {handler} }} }} }}
""")
    return path


def capture(out: Path, extra: list[str], where: str) -> subprocess.Popen:
    process = subprocess.Popen(
        inside(CLIENT, "tcpdump", "-i", CLIENT[1], "-U", "--immediate-mode", *(extra or ["-s", "0"]), "-w", str(out),
               *([where] if where else [])), stderr=subprocess.PIPE, text=True)
    while "listening on" not in (line := process.stderr.readline()):
        if not line:
            raise RuntimeError("tcpdump did not start")
    return process


def stop(*processes: subprocess.Popen) -> None:
    time.sleep(0.7)  # let the last segments and the closing handshake arrive
    for process in processes:
        process.terminate()
    for process in processes:
        process.wait(timeout=10)


def talk(command: list[str], folder: Path, ready) -> object:
    """Run a client that says when its first exchange is done, start the late capture there."""
    captures = [capture(folder / f"{name}.pcap", *how) for name, how in FILTERS.items()]
    client = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True)
    said = ready(client)
    time.sleep(0.3)
    captures.append(capture(folder / "late_start.pcap", [], ""))
    _, errors = client.communicate("go\n", timeout=30)
    stop(*captures)
    if client.returncode:
        raise RuntimeError(f"client failed: {errors[-600:]}")
    return said if said else errors


def run_tls(spec: dict, folder: Path, work: Path, certs: dict) -> dict:
    servers = []
    try:
        if spec["kind"] == "app":
            servers.append(subprocess.Popen(
                inside(SERVER, sys.executable, str(HERE / "app.py"), spec["flaw"])))
        servers.append(subprocess.Popen(
            inside(SERVER, "nginx", "-c", str(nginx_config(spec, work, certs)), "-p", str(work))))
        time.sleep(1.0)
        (work / "spec.json").write_text(json.dumps(spec))
        keylog = folder / "sslkeylog.txt"

        def ready(client: subprocess.Popen) -> dict:
            line = client.stdout.readline()
            if not line:
                raise RuntimeError(f"no handshake: {client.stderr.read()[-600:]}")
            return json.loads(line)

        return talk(inside(CLIENT, sys.executable, str(HERE / "client.py"), str(work / "spec.json"),
                           str(keylog)), folder, ready)
    finally:
        for server in servers:
            server.terminate()
            server.wait(timeout=10)


def run_ssh(spec: dict, folder: Path, work: Path) -> dict:
    for name, kind in (("host_ed25519", ["-t", "ed25519"]), ("host_rsa", ["-t", "rsa", "-b", "3072"]),
                       ("user", ["-t", "ed25519"])):
        if not (work / name).exists():
            sh("ssh-keygen", "-q", "-N", "", *kind, "-f", str(work / name))
    host = work / ("host_rsa" if spec["hostkey"] == "ssh-rsa" else "host_ed25519")
    (work / "authorized_keys").write_text((work / "user.pub").read_text())
    config = work / "sshd_config"
    config.write_text(
        f"ListenAddress {SERVER[2]}\nPort 22\nHostKey {host}\nKexAlgorithms {spec['kex']}\n"
        f"Ciphers {spec['cipher']}\nMACs {spec['mac']}\nHostKeyAlgorithms {spec['hostkey']}\n"
        f"AuthorizedKeysFile {work}/authorized_keys\nPermitRootLogin yes\nStrictModes no\n"
        "UsePAM no\nPidFile none\n")
    Path("/run/sshd").mkdir(exist_ok=True)
    server = subprocess.Popen(inside(SERVER, "/usr/sbin/sshd", "-D", "-e", "-f", str(config)),
                              stderr=subprocess.DEVNULL)
    try:
        time.sleep(1.0)
        command = inside(
            CLIENT, "ssh", "-v", "-F", "/dev/null", "-i", str(work / "user"),
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", f"KexAlgorithms={spec['kex']}", "-o", f"Ciphers={spec['cipher']}",
            "-o", f"MACs={spec['mac']}", "-o", f"HostKeyAlgorithms={spec['hostkey']}",
            f"root@{SERVER[2]}", "echo ready; read line; for i in 1 2 3 4; do echo reply $i; done")

        def ready(client: subprocess.Popen) -> None:
            if client.stdout.readline().strip() != "ready":
                raise RuntimeError(f"ssh did not log in: {client.stderr.read()[-600:]}")

        log = talk(command, folder, ready)
        agreed = re.findall(r"debug1: kex: (.+)", log)
        return {"agreed": agreed}
    finally:
        server.terminate()
        server.wait(timeout=10)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--only", nargs="*")
    args = parser.parse_args()
    registered = json.loads((HERE / "scenarios.json").read_text(encoding="utf-8"))
    network()
    cases = []
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        certs = certificates(work)
        try:
            for spec in registered["scenarios"]:
                if args.only and spec["id"] not in args.only:
                    continue
                folder = args.out / spec["id"]
                shutil.rmtree(folder, ignore_errors=True)
                folder.mkdir(parents=True)
                said = (run_ssh(spec, folder, work) if spec["kind"] == "ssh"
                        else run_tls(spec, folder, work, certs))
                files = {p.name: "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()
                         for p in sorted(folder.iterdir())}
                cases.append({"id": spec["id"], "negotiated": said, "files": files})
                print(spec["id"], said, flush=True)
        finally:
            for ns, _, _ in (CLIENT, SERVER):
                subprocess.run(["ip", "netns", "del", ns], check=False, capture_output=True)
    software = {"nginx": sh("nginx", "-v").stderr.strip(), "ssh": sh("ssh", "-V").stderr.strip(),
                "tcpdump": sh("tcpdump", "--version").stdout.splitlines()[0]}
    (args.out / "manifest.json").write_text(json.dumps(
        {"captured_on": datetime.now(UTC).date().isoformat(), "software": software,
         "cases": cases}, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
