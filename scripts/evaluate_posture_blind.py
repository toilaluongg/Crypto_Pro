"""Blind round for the infrastructure, certificate, contract and TLS-client checks.

scan DIR OUT.json
    Every finding on the files that scripts/sample_posture.py wrote, with the class the product
    gives it and the text of the line, for reading by hand. OUT stays outside the repository: it
    holds third-party text.
planted DIR OUT.json --seed N --per-package 3
    Flaws planted at real places in those files, each scanned alone before and after:
    tls_off       `rejectUnauthorized: false,` put first in an object literal given to
                  https.request/https.get/tls.connect/new (https.)Agent
    unencrypted   `encrypted = true` or `storage_encrypted = true` inside a Terraform resource
                  turned to false
    env_secret    a literal `- name:`/`value:` pair under a container's env renamed DB_PASSWORD
                  with a non-placeholder value
Nothing in the files is executed. Usage: python -I scripts/evaluate_posture_blind.py ...
"""
from __future__ import annotations

import argparse
import json
import random
import re
import tempfile
from collections import Counter
from pathlib import Path

from keynonce_guard.archives import UploadRejected
from keynonce_guard.config import Settings
from keynonce_guard.exploitability import assess
from keynonce_guard.ingest import SourceFile
from keynonce_guard.misuse import _blank
from keynonce_guard.posture.service import PostureScanService
from keynonce_guard.service import ScanService
from keynonce_guard.storage import EvidenceStore

SOURCE_KINDS = {"solidity", "tls_js"}
MISUSE_RULES = {"KN040", "KN041", "KN042", "KN043", "KN044", "KN054"}


class Scanner:
    def __init__(self, work: Path) -> None:
        settings = Settings(work / "db.sqlite", False, "", "", "", 1)
        self.source = ScanService(settings, EvidenceStore(work / "db.sqlite"))
        self.posture = PostureScanService(settings, None)

    def findings(self, kind: str, files: dict[str, bytes]) -> list[dict]:
        if kind in SOURCE_KINDS:
            texts = [SourceFile(p, b.decode("utf-8", "replace")) for p, b in files.items()]
            found = [f for f in self.source.scan_sources(texts).findings if f.rule_id in MISUSE_RULES]
        else:
            try:
                found = self.posture.scan_uploads(list(files.items())).findings
            except UploadRejected:
                return []
        return [{"rule": f.rule_id, "reason": (f.evidence.get("reason_codes") or [""])[0],
                 "path": f.location.path, "line": f.location.line,
                 "class": assess(f.rule_id, f.evidence)["class"]} for f in found]


def packages(root: Path) -> list[tuple[str, str, dict[str, bytes]]]:
    out = []
    for kind_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        for package in sorted(p for p in kind_dir.iterdir() if p.is_dir()):
            files = {str(f.relative_to(package)): f.read_bytes()
                     for f in sorted(package.rglob("*")) if f.is_file()}
            out.append((kind_dir.name, package.name, files))
    return out


def scan(root: Path, out: Path) -> None:
    rows = []
    with tempfile.TemporaryDirectory() as work:
        scanner = Scanner(Path(work))
        for kind, name, files in packages(root):
            for f in scanner.findings(kind, files):
                lines = files.get(f["path"], b"").decode("utf-8", "replace").splitlines()
                text = lines[f["line"] - 1].strip()[:200] if 0 < f["line"] <= len(lines) else ""
                rows.append({"kind": kind, "package": name, **f, "text": text})
    out.write_text(json.dumps(rows, indent=1, ensure_ascii=False) + "\n", "utf-8")
    print(len(rows), "findings", dict(Counter((r["kind"], r["class"]) for r in rows)))


TLS_CALL = re.compile(r"\b(?:https\.(?:request|get)|tls\.connect|new\s+(?:https\.)?Agent)\s*\("
                      r"(?:[^(){};]{0,80},\s*)?\{")
ENCRYPTED = re.compile(r"(?m)^(\s*(?:storage_)?encrypted\s*=\s*)true\b")
TF_BLOCK = re.compile(r'(?m)^(resource|module|variable|data|locals|output)\b')
ENV_PAIR = re.compile(r"(?m)^(\s*-\s*name:\s*)['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?\s*\n(\s+value:\s*)"
                      r"(['\"]?)([^\s'\"{][^\n]*?)\4\s*$")
WORKLOAD = re.compile(r"(?m)^kind:\s*(?:Pod|Deployment|StatefulSet|DaemonSet|ReplicaSet|Job|CronJob)\s*$")


def sites(kind: str, path: str, text: str) -> list[tuple[str, int, str]]:
    """(operator, line, mutated text) for every place the operators fit."""
    out = []
    if kind == "tls_js" and path.lower().endswith((".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")) \
            and not path.lower().endswith((".d.ts", ".d.mts", ".d.cts")):
        clean = _blank(text, "js")  # code only: a call written in a comment is not a place to plant
        for m in TLS_CALL.finditer(clean):
            at = m.end()
            line = text[text.rfind("\n", 0, at) + 1:text.find("\n", at) % (len(text) + 1)]
            if "rejectUnauthorized" in line or len(line) > 1000:  # already unsafe, or minified
                continue
            out.append(("tls_off", text.count("\n", 0, at) + 1,
                        text[:at] + " rejectUnauthorized: false," + text[at:]))
    if kind == "terraform" and path.endswith(".tf"):
        for m in ENCRYPTED.finditer(text):
            heads = list(TF_BLOCK.finditer(text, 0, m.start()))
            if heads and heads[-1][1] == "resource":
                out.append(("unencrypted", text.count("\n", 0, m.start()) + 1,
                            text[:m.start()] + m[1] + "false" + text[m.end():]))
    if kind == "kubernetes" and WORKLOAD.search(text):
        for m in ENV_PAIR.finditer(text):
            if "{{" in m[0] or m[2].upper() in {"DB_PASSWORD"}:
                continue
            new = f"{m[1]}DB_PASSWORD\n{m[3]}\"Pl4nted-Value-7319\""
            out.append(("env_secret", text.count("\n", 0, m.start()) + 1,
                        text[:m.start()] + new + text[m.end():]))
    return out


EXPECT = {"tls_off": ("KN040", "REJECT_UNAUTHORIZED_FALSE"),
          "unencrypted": ("KN046", "STORAGE_NOT_ENCRYPTED"),
          "env_secret": ("KN048", "SECRET_IN_CONTAINER_ENV")}


def planted(root: Path, out: Path, seed: int, per_package: int) -> None:
    rng, rows = random.Random(seed), []
    with tempfile.TemporaryDirectory() as work:
        scanner = Scanner(Path(work))
        for kind, name, files in packages(root):
            found = [(p, s) for p, b in files.items()
                     for s in sites(kind, p, b.decode("utf-8", "replace"))]
            for path, (operator, line, text) in rng.sample(found, min(per_package, len(found))):
                rule, reason = EXPECT[operator]
                def same(found: list[dict], rule: str = rule, reason: str = reason) -> list[dict]:
                    return [f for f in found if (f["rule"], f["reason"]) == (rule, reason)]

                before = same(scanner.findings(kind, {path: files[path]}))
                after = same(scanner.findings(kind, {path: text.encode()}))
                new = after if len(after) > len(before) else []
                rows.append({"kind": kind, "package": name, "path": path, "line": line,
                             "operator": operator, "detected": bool(new),
                             "class": new[0]["class"] if new else None})
    out.write_text(json.dumps(rows, indent=1, ensure_ascii=False) + "\n", "utf-8")
    tally = Counter((r["operator"], r["detected"]) for r in rows)
    print(len(rows), "planted", dict(tally))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["scan", "planted"])
    parser.add_argument("root", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--per-package", type=int, default=3)
    args = parser.parse_args()
    if args.mode == "scan":
        scan(args.root, args.out)
    else:
        planted(args.root, args.out, args.seed, args.per_package)


if __name__ == "__main__":
    main()
