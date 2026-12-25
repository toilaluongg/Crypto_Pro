"""Runs open-source npm packages in an isolated lab, to referee the source findings.

A source finding says what the code would do. Here the package is really called: two messages
under one secret, one under another, in two processes. The recorder notes HMACs of the key, nonce
and salt that reach node:crypto or WebCrypto, so a repeat is seen and not argued.

Never part of the product. Exception approved by the owner on 2026-12-25 (AGENTS.md):
- dependencies come from `npm install --ignore-scripts`, which runs no code of any package;
- a package runs only in new mount, PID, network, IPC and UTS namespaces, in an empty root that
  holds node, its libraries and the package read-only, as nobody, without capabilities,
  environment or network, with CPU, memory, process and file limits and 60 seconds;
- a probe checks all of that from the inside before the first package. If a check fails, stop.

Usage: python -I scripts/run_npm_lab.py WORK_DIR OUT.json --scan SCAN.json --list LIST.json
(SCAN from evaluate_js.py, LIST from sample_npm.py)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import secrets
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parents[1] / "lab" / "npm"
SECONDS = 60
# the reasons that a repeat can settle; an iteration count or a use of Math.random is not one
REFEREED = {"KEY_CONSTANT", "SECRET_CONSTANT", "PASSWORD_CONSTANT", "IV_CONSTANT", "NONCE_CONSTANT",
            "SALT_CONSTANT", "NONCE_MADE_ONCE_PER_PROCESS", "IV_MADE_ONCE_PER_PROCESS", "IV_DERIVED_FROM_KEY"}
RULES = {"KN001", "KN002", "KN003", "KN033"}
NODE = Path(shutil.which("node") or "/missing").resolve()
SETPRIV = Path(shutil.which("setpriv") or "/missing").resolve()
SETUP = r"""
set -eu
root=$1; app=$2; out=$3; shift 3
mount --make-rprivate /
mount -t tmpfs -o size=1m,mode=755,nosuid,nodev lab "$root"
mkdir -p "$root"/app "$root"/lab "$root"/tmp "$root"/dev "$root"/proc "$root"/old
bind() { mount --bind "$1" "$2"; mount -o remount,bind,ro,nosuid,nodev "$2"; }
bind "$app" "$root/app"
bind "$LAB_FILES" "$root/lab"
for file in $LAB_LIBRARIES; do
  mkdir -p "$root$(dirname "$file")"; : > "$root$file"; bind "$(readlink -f "$file")" "$root$file"
done
: > "$root/node"; bind "$LAB_NODE" "$root/node"
: > "$root/setpriv"; bind "$LAB_SETPRIV" "$root/setpriv"
for name in null urandom; do
  : > "$root/dev/$name"; mount --bind "/dev/$name" "$root/dev/$name"
done
mount -t proc -o nosuid,nodev,noexec proc "$root/proc"
mount -t tmpfs -o size=64m,mode=1777,nosuid,nodev,noexec lab "$root/tmp"
mount -o remount,ro,nosuid,nodev "$root"
exec 4>"$out"
prlimit --pid $$ --cpu=60 --data=1500000000 --nproc=64:64 --fsize=20000000 --nofile=256 --core=0
cd "$root"; pivot_root . old; cd /
LD_LIBRARY_PATH=/old/lib/x86_64-linux-gnu:/old/usr/lib/x86_64-linux-gnu /old/usr/bin/umount -l /old
for name in $(compgen -e); do unset "$name"; done
set +e
/setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs --bounding-set=-all \
  --inh-caps=-all --ambient-caps=-all /node --max-old-space-size=512 "$@" 4>&- 2>/dev/null
[ -f /tmp/events.jsonl ] && printf '%s\n' "$(</tmp/events.jsonl)" >&4
exit 0
"""


def libraries() -> list[str]:
    listed = "".join(subprocess.run(["ldd", tool], capture_output=True, text=True, check=True).stdout
                     for tool in (NODE, SETPRIV))
    return sorted(set(re.findall(r"(/\S+) \(0x", listed)))


def jail(app: Path, out: Path, *arguments: str) -> str:
    """What node prints when it runs with these arguments inside the lab, on the folder `app`."""
    root = Path(tempfile.mkdtemp(prefix="root-", dir=out.parent))
    command = ["unshare", "--mount", "--pid", "--net", "--ipc", "--uts", "--fork", "--kill-child",
               "bash", "-c", SETUP, "lab", str(root), str(app), str(out), *arguments]
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LAB_NODE": str(NODE), "LAB_FILES": str(HERE),
           "LAB_SETPRIV": str(SETPRIV), "LAB_LIBRARIES": " ".join(libraries())}
    try:
        done = subprocess.run(command, capture_output=True, env=env, timeout=SECONDS,
                              check=False, stdin=subprocess.DEVNULL)
        if done.returncode:
            raise RuntimeError(done.stderr.decode("utf-8", "replace")[-400:])
        return done.stdout[:2_000_000].decode("utf-8", "replace")
    except subprocess.TimeoutExpired as stopped:
        return (stopped.stdout or b"")[:2_000_000].decode("utf-8", "replace")
    finally:
        root.rmdir()


def check_isolation(work: Path) -> dict:
    """Asks the probe, from the inside, what a package could reach. Anything unexpected stops us."""
    app = work / "probe"
    app.mkdir(parents=True, exist_ok=True)
    seen = json.loads(jail(app, work / "probe.out", "/lab/probe.cjs"))
    wanted = {"uid": 65534, "gid": 65534, "groups": [65534], "old_root": [],
              "environment": ["_"],  # set by bash itself: the path of the program it starts

              "host_folders_hidden": True, "package_read_only": True, "system_read_only": True,
              "capabilities": "0" * 16, "bounding": "0" * 16, "no_new_privileges": True,
              "names_resolve": False, "network_reached": False, "interfaces": []}
    wrong = {k: seen.get(k) for k, v in wanted.items() if seen.get(k) != v}
    allowed = {"app", "dev", "lab", "lib", "lib64", "node", "old", "proc", "setpriv", "tmp", "usr"}
    if wrong or not set(seen["root"]) <= allowed or seen["limits"].get("cpu time") != "60":
        raise SystemExit(f"isolation is not complete, nothing was run: {wrong or seen}")
    return seen


def pick(scans: list[Path], lists: list[Path], seed: int, controls: int) -> list[dict]:
    """Every package with an open finding on a key, nonce or salt, and as many drawn without."""
    versions = {k["name"].replace("/", "__"): k for p in lists for k in json.loads(p.read_text())["kept"]}
    found, clean = [], []
    for row in (r for p in scans for r in json.loads(p.read_text())):
        about = versions.get(row["package"])
        if about is None:
            continue
        sites = [{k: f[k] for k in ("rule", "reason", "path", "line", "class")}
                 for f in row.get("findings", []) if f["code"] == "product"
                 and f["rule"] in RULES and f["class"] in ("likely", "unproven")]
        (found if sites else clean).append({"name": about["name"], "version": about["version"],
                                            "tarball_sha256": about["tarball_sha256"], "sites": sites})
    clean.sort(key=lambda p: p["name"])
    return found + random.Random(seed).sample(clean, min(controls, len(clean)))


def install(package: dict, folder: Path) -> str:
    """Downloads the package and what it needs. No script of any package runs here."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "package.json").write_text('{"name": "lab", "version": "1.0.0", "private": true}')
    done = subprocess.run(
        ["npm", "install", f"{package['name']}@{package['version']}", "--ignore-scripts", "--omit=dev",
         "--no-audit", "--no-fund", "--no-bin-links", "--legacy-peer-deps", "--loglevel=error"],
        cwd=folder, capture_output=True, text=True, timeout=300, check=False)
    return "" if done.returncode == 0 else "npm install failed"


def lines_of(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def run(package: dict, work: Path, lab_key: str) -> dict:
    folder = work / hashlib.sha256(package["name"].encode()).hexdigest()[:16]
    result = {**package, "loaded": False, "events": [], "given": []}
    try:
        result["problem"] = install(package, folder / "app")
        if not result["problem"]:
            shutil.copy(HERE / "driver.mjs", folder / "app")  # so that `import(name)` finds it
            for number in ("1", "2"):  # two processes: does the value survive a restart?
                out = folder / f"events{number}.jsonl"
                said = lines_of(jail(folder / "app", out, "--require", "/lab/recorder.cjs",
                                     "/app/driver.mjs", lab_key, package["name"], number))
                for part in said:
                    result["given"] = sorted({*result["given"], *part.get("given", [])})
                    result["loaded"] |= bool(part.get("loaded"))
                    result.setdefault("failed", []).extend(part.get("failed", []))
                    result["reached"] = result.get("reached", 0) + part.get("reached", 0)
                result["events"] += [e for e in lines_of(out.read_text("utf-8", "replace"))
                                     if isinstance(e, dict) and "at" in e]
    except (RuntimeError, subprocess.SubprocessError, OSError) as error:
        result["problem"] = type(error).__name__ + str(error)[-200:]
    shutil.rmtree(folder, ignore_errors=True)
    return result


def verdict(answers: list[bool]) -> str:
    """One way of calling can put the driver's own text in a slot, so all ways have to agree."""
    return "unknown" if not answers else "yes" if all(answers) else "no" if not any(answers) else "mixed"


def sites(events: list[dict], given: set[str], name: str = "") -> list[dict]:
    """What was seen at each line of the package that led to a cipher or a key derivation: does the
    key, nonce or salt stay the same when only the message, the secret or the process changes?
    A value that the driver itself passed in is left out."""
    at: dict[tuple[str, int, str], dict[tuple[int, str], dict]] = {}
    closest: set[tuple[str, int, str]] = set()
    for event in events:
        own = f"{name}/"  # the innermost line of the package, below it only its dependencies
        inner = next((tuple(place) for place in event["at"] if place[0].startswith(own)), None)
        for path, line in {tuple(place) for place in event["at"]}:
            order = at.setdefault((path, line, event["does"]), {}).setdefault(
                (event["group"], event["algorithm"]), {})
            if (path, line) == inner:
                closest.add((path, line, event["does"]))
            order.setdefault((event["run"], event["secret"], event["message"]), event)
    out = []
    for (path, line, does), groups in sorted(at.items()):
        def same(what: str, one: tuple, two: tuple, groups: dict = groups) -> str:
            pairs = [(g[one].get(what), g[two].get(what)) for g in groups.values()
                     if one in g and two in g]
            return verdict([a == b for a, b in pairs if a and b and a not in given and b not in given])
        free = [e for g in groups.values() for e in g.values()
                if e["nonce"] and e["nonce"] not in given]
        first, message, secret, restart = (1, 0, 0), (1, 0, 1), (1, 1, 0), (2, 0, 0)
        out.append({
            "path": path, "line": line, "does": does, "ways": len(groups),
            "closest": (path, line, does) in closest,
            "algorithms": sorted({name for _, name in groups}),
            "nonce_same": {"message": same("nonce", first, message),
                           "secret": same("nonce", first, secret),
                           "process": same("nonce", first, restart)},
            "key_same": {"secret": same("key", first, secret),
                         "process": same("key", first, restart)},
            "nonce_fixed": len({e["nonce"] for e in free}) == 1 and len({e["key"] for e in free}) > 2,
            "nonce_given": all(e["nonce"] in given for g in groups.values()
                               for e in g.values() if e["nonce"])})
    return out


def key_fixed(events: list[dict], path: str, line: int, given: set[str]) -> str:
    """Is the key seen at this line used under two secrets and again after a restart?"""
    keys = {e["key"] for e in events if [path, line] in e["at"] and e["key"]} - given
    users: dict[str, set] = {k: set() for k in keys}
    for e in events:
        if e["key"] in users:
            users[e["key"]].add((e["run"], e["secret"]))
    return verdict([len({r for r, _ in u}) > 1 and len({s for _, s in u}) > 1
                    for u in users.values()])


def referee(row: dict) -> dict:
    """Puts what the run showed next to each source finding of the package."""
    seen = sites(row["events"], set(row["given"]), row["name"])
    inside = f"{row['name']}/"
    judged = []
    for finding in row["sites"]:
        does = {"KN001": {"encrypt", "derive", "import", "sign"}, "KN033": {"derive"}}.get(
            finding["rule"], {"encrypt"})
        fits = [s for s in seen if s["does"] in does and s["path"].startswith(inside)]
        near = [s for s in fits if s["path"] == inside + finding["path"]
                and abs(s["line"] - finding["line"]) <= 3]
        near.sort(key=lambda s: abs(s["line"] - finding["line"]))
        built = [s for s in fits if finding["path"].endswith(("ts", "tsx"))  # only its build can run
                 and Path(s["path"]).stem == Path(finding["path"]).stem]
        what, other = ("key_same", "secret") if finding["rule"] == "KN001" else ("nonce_same", (
            "secret" if finding["rule"] == "KN033" else "message"))
        answers = {("yes" if what == "nonce_same" and s["nonce_fixed"] else s[what][other])
                   for s in near[:1] or built}
        if finding["rule"] == "KN001" and near:  # follow the very key that was loaded there
            answers = {key_fixed(row["events"], inside + finding["path"], near[0]["line"],
                                 set(row["given"]))}
        answer = "not judged" if finding["reason"] not in REFEREED else "not reached" if not answers \
            else answers.pop() if len(answers) == 1 else "mixed"
        judged.append({**finding, "answer": answer})
    flagged = {Path(f["path"]).stem for f in row["sites"]}
    missed = [s for s in seen if s["closest"] and s["does"] == "encrypt"
              and s["nonce_same"]["message"] == "yes" and s["nonce_same"]["process"] == "yes"
              and not any(a.lower().endswith("ecb") for a in s["algorithms"])
              and Path(s["path"]).stem not in flagged]
    return {"findings": judged, "repeats_without_finding": missed, "sites_seen": len(seen)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--scan", type=Path, action="append", required=True)
    parser.add_argument("--list", type=Path, action="append", required=True)
    parser.add_argument("--controls", type=int, default=40)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    isolation = check_isolation(args.work.resolve())
    packages, lab_key = pick(args.scan, args.list, args.seed, args.controls), secrets.token_hex(32)
    with ThreadPoolExecutor(args.jobs) as pool:
        rows = list(pool.map(lambda p: run(p, args.work.resolve(), lab_key), packages))
    args.out.write_text(json.dumps({"isolation": isolation, "packages": [
        {**row, **referee(row)} for row in rows]}))
    print(len(rows), "packages;", sum(r["loaded"] for r in rows), "loaded;",
          sum(bool(r["events"]) for r in rows), "reached node:crypto or WebCrypto")


if __name__ == "__main__":
    main()
