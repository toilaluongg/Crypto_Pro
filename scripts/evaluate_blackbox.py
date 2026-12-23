"""Black-box test: upload captures nobody has labelled to the running web service, as a user would.

What makes it black-box:
  * the program is started as a separate process and is only spoken to over HTTP; nothing of the
    project is imported here, and only the JSON report is read;
  * every capture is renamed (`capture-0001.pcap`) and decryption secrets embedded in a pcapng are
    removed, so neither the name nor a key helps; no key log, source code or configuration is given;
  * a capture that was downloaded as .gz is uploaded as .gz;
  * the answers come from Wireshark (scripts/capture_reference.py), another program.

    python scripts/evaluate_blackbox.py DIR [DIR ...] --skip SEEN [SEEN ...] --out result.json --show
    python scripts/evaluate_blackbox.py DIR --sample 100 --seed 7      # any 100 captures
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import math
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from capture_reference import KINDS, NoAnswer, legacy, reference

MAGIC = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",
         b"\x0a\x0d\x0d\x0a"}


def wilson(found: int, total: int) -> list[float] | None:
    if not total:
        return None
    z, p = 1.959964, found / total
    centre, spread = p + z * z / (2 * total), z * math.sqrt(p * (1 - p) / total + z * z / (4 * total**2))
    return [round((centre - spread) / (1 + z * z / total), 4),
            round((centre + spread) / (1 + z * z / total), 4)]


def kind_of(rule: str, reason: str) -> str | None:
    """The published meaning of a rule id and reason code -> one of the kinds of the reference."""
    if rule == "KN018":
        return "cleartext_credentials"
    if rule == "KN038":
        return "weak_kerberos" if reason.startswith("KERBEROS") else "weak_ike"
    if rule == "KN010" and "VERSION" in reason:
        return "legacy_tls"
    if rule == "KN010" and reason.startswith(("WEAK_CIPHER", "EXPORT", "NO_FORWARD_SECRECY_RSA")):
        return "weak_cipher"
    return None


# Reason codes of KN018 / KN039 / KN016 -> the kinds of capture_reference.legacy().
LEGACY = {
    "NTLMV1_RESPONSE_DES": "ntlmv1", "NTLMV2_RESPONSE_OPEN_TO_GUESSING": "ntlmv2",
    "SMB1_PASSWORD_CLEARTEXT": "smb_password", "VNC_AUTHENTICATION_DES_8_CHARACTERS": "vnc",
    "RDP_STANDARD_SECURITY_RC4_40": "rdp", "RDP_STANDARD_SECURITY_RC4_56": "rdp",
    "RDP_STANDARD_SECURITY_RC4_128": "rdp", "RDP_STANDARD_SECURITY_3DES": "rdp",
    "WIFI_FRAME_ENCRYPTED_WITH_WEP_RC4": "wep", "WIFI_NETWORK_ACCEPTS_TKIP_RC4": "tkip",
    "TACACS_MD5_OBFUSCATION_RFC8907": "tacacs",
    "TACACS_UNENCRYPTED_FLAG_CLEARTEXT": "tacacs_password",
    "RADIUS_WITHOUT_MESSAGE_AUTHENTICATOR_CVE_2024_3596": "radius",
    "OSPF_PASSWORD_CLEARTEXT": "ospf", "RIP_PASSWORD_CLEARTEXT": "rip",
    "HSRP_PASSWORD_CLEARTEXT": "hsrp", "HSRP_DEFAULT_PASSWORD_CISCO": "hsrp",
    "VRRP_PASSWORD_CLEARTEXT": "vrrp", "GLBP_PASSWORD_CLEARTEXT": "glbp",
    "BFD_PASSWORD_CLEARTEXT": "bfd", "PPP_PAP_PASSWORD_CLEARTEXT": "pap",
    "ROUTING_KEYED_MD5_RFC6151": "routing_md5", "MS_CHAP_RESPONSE_DES": "ms_chap",
    "CHAP_MD5_RESPONSE_OPEN_TO_GUESSING": "chap_md5",
    "POSTGRES_MD5_RESPONSE_OPEN_TO_GUESSING": "pgsql_md5",
    "MYSQL_NATIVE_SHA1_RESPONSE_OPEN_TO_GUESSING": "mysql",
    "REXEC_PASSWORD_CLEARTEXT": "rexec", "TCP_MD5_SIGNATURE_OBSOLETE_RFC5925": "tcp_md5",
    "EAP_LEAP_RESPONSE_DES": "leap", "EAP_MD5_RESPONSE_OPEN_TO_GUESSING": "eap_md5",
    "SSH_PROTOCOL_1_SERVER": "ssh1", "SSH_PROTOCOL_1_CLIENT": "ssh1",
}


def legacy_reported(report: dict) -> set[str]:
    found = set()
    for finding in report.get("findings", []):
        evidence = finding["evidence"]
        for reason in evidence.get("reason_codes", []):
            if reason in LEGACY:
                found.add(LEGACY[reason])
            elif reason.startswith("DNSSEC_SIGNED"):
                found.add("dnssec")
            elif reason.startswith("R_COMMAND"):
                found.add(evidence.get("protocol") or "rsh")
            elif reason == "HTTP_DIGEST_HASH_OPEN_TO_GUESSING" and "sip" in str(
                    evidence.get("endpoints")):
                found.add("sip_digest")
    return found


class Service:
    """The program under test, in its own process with an empty database."""

    def __init__(self, command: str) -> None:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        self.home = tempfile.mkdtemp(prefix="blackbox-")
        env = {**os.environ, "KEYNONCE_DB_PATH": f"{self.home}/db.sqlite", "AI_ENABLED": "false",
               "KNG_OFFLINE": "true"}
        env.pop("KNG_API_TOKEN", None)
        self.process = subprocess.Popen(
            [*command.split(), "serve", "--port", str(self.port)], cwd=self.home, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(120):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{self.port}/health", timeout=2).read()
                return
            except OSError:
                time.sleep(0.5)
        raise SystemExit("the service did not start")

    def upload(self, name: str, content: bytes) -> tuple[int, dict]:
        mark = "blackbox" + hashlib.sha256(content).hexdigest()[:24]
        body = (f'--{mark}\r\nContent-Disposition: form-data; name="files"; filename="{name}"\r\n'
                "Content-Type: application/octet-stream\r\n\r\n").encode() + content + \
            f"\r\n--{mark}--\r\n".encode()
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/v1/captures/scans", data=body,
            headers={"Content-Type": f"multipart/form-data; boundary={mark}"})
        try:
            with urllib.request.urlopen(request, timeout=900) as answer:
                return answer.status, json.load(answer)
        except urllib.error.HTTPError as error:
            return error.code, {"detail": error.read().decode("utf-8", "replace")[:300]}

    def close(self) -> None:
        self.process.terminate()
        self.process.wait(20)
        shutil.rmtree(self.home, ignore_errors=True)


def reported(report: dict) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for finding in report.get("findings", []):
        evidence = finding["evidence"]
        servers = {evidence["server"]} if evidence.get("server") else {
            re.split("[/<]", e, maxsplit=1)[0] for e in evidence.get("endpoints", [])}
        for reason in evidence.get("reason_codes", []):
            kind = kind_of(finding["rule_id"], reason)
            if kind:
                out.setdefault(kind, set()).update(re.sub(r"[\[\]]", "", s) for s in servers)
    return out


def content_of(path: Path) -> bytes | None:
    """The capture in a file, unpacked when it is a .gz; None for anything else."""
    with path.open("rb") as stream:
        head = stream.read(4)
    if head in MAGIC:
        return path.read_bytes()
    if head[:3] == b"\x1f\x8b\x08":
        try:
            with gzip.open(path) as stream:
                if stream.read(4) in MAGIC:
                    return gzip.decompress(path.read_bytes())
        except (OSError, EOFError, zlib.error):
            return None
    return None


def blind_copy(path: Path, index: int, folder: Path) -> Path:
    """The capture without its name and without secrets that its author put in it."""
    content = content_of(path)
    ng = content[:4] == b"\x0a\x0d\x0d\x0a"
    target = folder / f"capture-{index:04d}{'.pcapng' if ng else '.pcap'}"
    target.write_bytes(content)
    if ng and shutil.which("editcap"):
        clean = target.with_suffix(".clean")
        done = subprocess.run(["editcap", "--discard-all-secrets", str(target), str(clean)],
                              capture_output=True, check=False)
        if done.returncode == 0:
            clean.replace(target)
        clean.unlink(missing_ok=True)
    return target


def find(folders: list[Path]) -> dict[str, Path]:
    """sha256 -> file, for everything that starts like a capture whatever its name says."""
    found: dict[str, Path] = {}
    for base in folders:
        for path in sorted(base.rglob("*")):
            if path.is_file() and not path.is_symlink() and ".git" not in path.parts:
                content = content_of(path)
                if content is not None:
                    found.setdefault(hashlib.sha256(content).hexdigest(), path)
    return found


def judge(service: Service, path: Path, index: int, folder: Path) -> dict:
    copy = blind_copy(path, index, folder)
    unanswered = ""
    try:
        truth, old = reference(copy), legacy(copy)
    except NoAnswer as exc:
        truth, old, unanswered = {}, set(), str(exc)
    name, content = copy.name, copy.read_bytes()
    if path.read_bytes()[:2] == b"\x1f\x8b":
        name, content = name + ".gz", gzip.compress(content)
    began = time.perf_counter()
    status, report = service.upload(name, content)
    spent = time.perf_counter() - began
    copy.unlink()
    ours = {} if unanswered else reported(report)
    rows = {}
    for kind in KINDS:
        mine = ours.get(kind, set())
        weak = {s for (k, s), bad in truth.items() if k == kind and bad}
        if kind == "weak_ike":  # either end may be named: compare conversations, not ends
            weak, mine = ({"conversation"} if weak else set()), ({"conversation"} if mine else set())
        if weak == {":0"} and mine and not any(s.count(".") == 3 for s in mine):
            weak = set(mine)  # no IP address in the frame: Wireshark's row names nobody
        clean = {s for (k, s), bad in truth.items() if k == kind and not bad}
        rows[kind] = {"both": sorted(weak & mine), "missed": sorted(weak - mine),
                      "only_ours": sorted(mine - weak), "silent_on_clean": len(clean - mine)}
    mine = set() if unanswered else legacy_reported(report)
    return {"legacy": {"both": sorted(old & mine), "missed": sorted(old - mine),
                       "only_ours": sorted(mine - old)},
            "capture": str(path), "sent_as": name, "no_reference": unanswered,
            "status": status, "seconds": round(spent, 2),
            "detail": report.get("detail", ""), "rows": rows, "findings": sorted(
                {(f["rule_id"], r) for f in report.get("findings", [])
                 for r in f["evidence"].get("reason_codes", [])})}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folders", type=Path, nargs="+")
    parser.add_argument("--skip", type=Path, nargs="*", default=[], help="captures already seen")
    parser.add_argument("--sample", type=int, help="take this many at random")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--command", default=f"{sys.executable} -m keynonce_guard.cli",
                        help="how to start the program under test")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--show", action="store_true", help="list the disagreements")
    args = parser.parse_args()
    seen = set(find(args.skip))
    paths = [p for digest, p in sorted(find(args.folders).items()) if digest not in seen]
    if args.sample and args.sample < len(paths):
        paths = random.Random(args.seed).sample(paths, args.sample)
    workers = max(1, (os.cpu_count() or 2) - 1)
    services = [Service(args.command) for _ in range(workers)]
    try:
        with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(workers) as pool:
            done = list(pool.map(
                lambda job: judge(services[job[0] % workers], job[1], job[0], Path(tmp)),
                enumerate(paths, 1)))
    finally:
        for service in services:
            service.close()
    table = {}
    for kind in KINDS:
        count = {k: sum(len(d["rows"][kind][k]) for d in done)
                 for k in ("both", "missed", "only_ours")}
        table[kind] = {**count, "silent_on_clean": sum(
            d["rows"][kind]["silent_on_clean"] for d in done),
            "recall_ci95": wilson(count["both"], count["both"] + count["missed"])}
        print(f"{kind:24}", table[kind])
    old = {k: Counter(kind for d in done for kind in d["legacy"][k])
           for k in ("both", "missed", "only_ours")}
    for kind in sorted(set().union(*old.values())):
        found, missed = old["both"][kind], old["missed"][kind]
        table[kind] = {"both": found, "missed": missed, "only_ours": old["only_ours"][kind],
                       "recall_ci95": wilson(found, found + missed)}
        print(f"{kind:24}", table[kind])
    found, total = (sum(t["both"] for t in table.values()),
                    sum(t["both"] + t["missed"] for t in table.values()))
    print("ALL", f"{found}/{total}", wilson(found, total))
    refused = [(d["capture"], d["status"], d["detail"]) for d in done if d["status"] != 201]
    slowest = max((d["seconds"] for d in done), default=0)
    print("captures", len(done), "refused", len(refused), "slowest", slowest, "s")
    unanswered = [(d["capture"], d["no_reference"]) for d in done if d["no_reference"]]
    for item in unanswered:
        print("NO REFERENCE", *item)
    for item in refused:
        print("REFUSED", *item)
    if args.out:
        args.out.write_text(json.dumps({
            "captures": len(done), "refused": refused, "no_reference": unanswered,
            "slowest_seconds": slowest, "kinds": table,
            "results": [{**d, "findings": [list(f) for f in d["findings"]]} for d in done]},
            indent=1, ensure_ascii=False) + "\n", "utf-8")
    for d in done if args.show else ():
        for name in d["legacy"]["missed"]:
            print("MISS", name, d["capture"][-90:])
        for name in d["legacy"]["only_ours"]:
            print("MORE", name, d["capture"][-90:])
        for kind, row in d["rows"].items():
            for label, key in (("MISS", "missed"), ("MORE", "only_ours")):
                if row[key]:
                    print(label, kind, d["capture"][-90:], len(row[key]), row[key][:4])


if __name__ == "__main__":
    main()
