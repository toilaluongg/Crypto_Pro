"""Blind round for the checks that read two statements together (py_logic.py, py_protocol.py,
tree_logic.py and the patterns of misuse.py that came with them).

scan DIR OUT.json
    Every finding of these checks on the packages under DIR (one folder each), with the lines around
    it for reading by hand. OUT stays outside the repository: it holds third-party text.
planted DIR OUT.json --seed N --per-package 2
    One flaw at a time put into real code, at places chosen by syntax alone, not by the analyzer. The
    file is scanned alone before and after; found means that one of the wanted reasons is new.
Nothing in the files is executed. Usage: python -I scripts/evaluate_logic_blind.py ...
"""
from __future__ import annotations

import argparse
import ast
import json
import random
import re
import tempfile
import warnings
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from pathlib import Path

from keynonce_guard.config import Settings
from keynonce_guard.exploitability import BY_LOGIC
from keynonce_guard.ingest import SourceFile
from keynonce_guard.service import ScanService
from keynonce_guard.source_facts import code_role
from keynonce_guard.storage import EvidenceStore

SUFFIXES = (".py", ".java", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")
CRYPTO = re.compile(r"cryptography|Crypto|jwt|jose|crypto|javax\.crypto|hashlib|\bpow\s*\(")
# reasons that existed before with one-line forms; counted apart
WIDENED = {"HASH_OF_SECRET_AND_MESSAGE", "GCM_TAG_TOO_SHORT", "DECRYPT_WITHOUT_VERIFY"}
AEAD = {"AESGCM", "ChaCha20Poly1305", "AESCCM"}
FRESH = re.compile(r"urandom|token_bytes|get_random_bytes")
NONCE = {"NONCE_REUSED_IN_FUNCTION", "NONCE_REUSED_FOR_EVERY_ITEM", "NONCE_FIXED_PER_PROCESS",
         "NONCE_FIXED_PER_OBJECT", "NONCE_MADE_ONCE_PER_PROCESS"}


def service() -> ScanService:
    work = Path(tempfile.mkdtemp(prefix="logic-"))
    settings = Settings(work / "db.sqlite", False, "", "", "", 1)
    return ScanService(settings, EvidenceStore(settings.db_path))


def read(folder: Path) -> dict[str, str]:
    texts = {p.relative_to(folder).as_posix(): p.read_text("utf-8", "replace")
             for p in sorted(folder.rglob("*")) if p.is_file() and p.suffix in SUFFIXES
             and p.stat().st_size < 1_000_000}
    return {p: t for p, t in texts.items() if CRYPTO.search(t)}


def found_in(files: dict[str, str], scanner: ScanService) -> list[dict]:
    result = scanner.scan_sources([SourceFile(p, t) for p, t in files.items()])
    return [{"rule": f.rule_id, "reason": f.evidence["reason_codes"][0], "path": f.location.path,
             "line": f.location.line} for f in result.findings if f.evidence.get("reason_codes")]


def scan_one(folder: Path) -> dict:
    warnings.simplefilter("ignore")
    files = read(folder)
    try:
        rows = found_in(files, service())
    except Exception as exc:  # noqa: BLE001 - a crash is a result of the round
        return {"package": folder.name, "files": len(files), "crash": repr(exc)[:300], "found": []}
    out = []
    for row in rows:
        if row["reason"] in BY_LOGIC or row["reason"] in WIDENED:
            lines = files[row["path"]].splitlines()
            at = row["line"]
            out.append({**row, "package": folder.name, "code": code_role(row["path"]),
                        "text": [f"{'>' if n == at else ' '}{n}: {lines[n - 1][:160]}" for n in
                                 range(max(1, at - 14), min(len(lines), at + 6) + 1)]})
    return {"package": folder.name, "files": len(files), "all_findings": len(rows), "found": out}


# ---------------------------------------------------------------- planted flaws: Python
def _name(node: ast.AST | None) -> str:
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(
        node, ast.Name) else ""


def _statements(home: ast.AST) -> Iterator[tuple[list, int]]:
    for node in ast.walk(home):
        for field in ("body", "orelse", "finalbody"):
            block = getattr(node, field, None)
            if isinstance(block, list):
                yield from ((block, i) for i in range(len(block)))


def python_flaws(text: str) -> Iterator[tuple[str, set[str], str]]:
    """(operator, wanted reasons, new text). Every operator works on a fresh parse."""
    if not re.search(r"\.encrypt\(|decrypt|encryptor|jwt\.decode|\.exchange\(", text):
        return

    def functions(tree: ast.Module) -> list[ast.AST]:
        return [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]

    def plant(operator: str, wanted: set[str], change) -> Iterator[tuple[str, set[str], str]]:
        draft = ast.parse(text)
        for at in [i for i, home in enumerate(functions(draft)) if change(draft, home)]:
            tree = ast.parse(text)
            if change(tree, functions(tree)[at]):
                yield operator, wanted, ast.unparse(ast.fix_missing_locations(tree))

    aead = any(re.search(rf"\b{n}\b", text) for n in AEAD)

    def sealed(home: ast.AST) -> tuple[ast.Call, str] | None:
        """`x.encrypt(nonce, ...)` with a nonce made by a secure generator in the same function."""
        fresh = {t.id for n in ast.walk(home) if isinstance(n, ast.Assign) and FRESH.search(
            ast.unparse(n.value)) for t in n.targets if isinstance(t, ast.Name)}
        for call in ast.walk(home):
            if isinstance(call, ast.Call) and _name(call.func) == "encrypt" and len(call.args) >= 2 \
                    and len(call.args) + len(call.keywords) == 3 and _name(call.args[0]) in fresh:
                return call, _name(call.args[0])
        return None

    def second_message(tree: ast.Module, home: ast.AST) -> bool:
        if not aead or (hit := sealed(home)) is None:
            return False
        for block, i in _statements(home):
            if not hasattr(block[i], "body") and any(n is hit[0] for n in ast.walk(block[i])):
                again = ast.parse(ast.unparse(hit[0])).body[0].value
                again.args[1] = ast.Name("other_message", ast.Load())
                block.insert(i, ast.Assign([ast.Name("other_sealed", ast.Store())], again))
                return True
        return False

    def nonce_at_import(tree: ast.Module, home: ast.AST) -> bool:
        if not aead or (hit := sealed(home)) is None:
            return False
        for block, i in _statements(home):
            if isinstance(block[i], ast.Assign) and [_name(t) for t in block[i].targets] == [hit[1]] \
                    and len(block) > 1:
                made = block.pop(i)
                outer = next(k for k, s in enumerate(tree.body) if any(n is home for n in ast.walk(s)))
                tree.body.insert(outer, made)
                return True
        return False

    def ciphertext_returned(tree: ast.Module, home: ast.AST) -> bool:
        for node in ast.walk(home):
            if isinstance(node, ast.Try):
                data = [c.args[1] for s in node.body for c in ast.walk(s) if isinstance(c, ast.Call)
                        and _name(c.func) == "decrypt" and len(c.args) >= 2
                        and isinstance(c.args[1], ast.Name)]
                for handler in node.handlers:
                    if data and _name(handler.type) == "InvalidTag":
                        handler.body = [ast.Return(ast.Name(data[0].id, ast.Load()))]
                        return True
        return False

    def no_finalize(tree: ast.Module, home: ast.AST) -> bool:
        body = ast.unparse(home)
        if "decryptor" not in body or "GCM(" not in body:
            return False
        for node in ast.walk(home):
            for field, value in ast.iter_fields(node):
                if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add) \
                        and isinstance(value.right, ast.Call) and _name(value.right.func) == "finalize":
                    setattr(node, field, value.left)
                    return True
        return False

    def iv_from_key(tree: ast.Module, home: ast.AST) -> bool:
        for call in ast.walk(home):
            if isinstance(call, ast.Call) and len(call.args) >= 2:
                algorithm, mode = call.args[:2]
                if _name(call.func) == "Cipher" and isinstance(algorithm, ast.Call) and algorithm.args \
                        and isinstance(algorithm.args[0], (ast.Name, ast.Attribute)) \
                        and isinstance(mode, ast.Call) and _name(mode.func) == "CBC" and mode.args \
                        and "encryptor" in ast.unparse(home):
                    mode.args[0] = ast.parse(f"{ast.unparse(algorithm.args[0])}[:16]").body[0].value
                    return True
                if ast.unparse(call.func) == "AES.new" and _name(mode) == "MODE_CBC" \
                        and len(call.args) == 3 and isinstance(algorithm, (ast.Name, ast.Attribute)) \
                        and ".encrypt(" in ast.unparse(home):
                    call.args[2] = ast.parse(f"{ast.unparse(algorithm)}[:16]").body[0].value
                    return True
        return False

    def token_picks(tree: ast.Module, home: ast.AST) -> bool:
        for call in ast.walk(home):
            if isinstance(call, ast.Call) and ast.unparse(call.func) == "jwt.decode" and call.args:
                for word in call.keywords:
                    if word.arg == "algorithms":
                        word.value = ast.parse("[jwt.get_unverified_header("
                                               f"{ast.unparse(call.args[0])})['alg']]").body[0].value
                        return True
        return False

    def no_kdf(tree: ast.Module, home: ast.AST) -> bool:
        body = ast.unparse(home)
        if ".exchange(" not in body or not re.search(r"\b(?:AESGCM|ChaCha20Poly1305|AES)\(", body):
            return False
        for node in ast.walk(home):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) \
                    and _name(node.value.func) == "derive" and len(node.value.args) == 1 \
                    and ast.unparse(node.targets[0]) != ast.unparse(node.value.args[0]):
                node.value = node.value.args[0]
                return True
        return False

    yield from plant("second_message", NONCE, second_message)
    yield from plant("nonce_at_import", NONCE, nonce_at_import)
    yield from plant("ciphertext_returned", {"UNVERIFIED_DATA_RETURNED"}, ciphertext_returned)
    yield from plant("no_finalize", {"DECRYPT_WITHOUT_FINALIZE"}, no_finalize)
    yield from plant("iv_from_key", {"IV_TAKEN_FROM_KEY"}, iv_from_key)
    yield from plant("token_picks", {"TOKEN_ALGORITHM_FROM_TOKEN"}, token_picks)
    yield from plant("no_kdf", {"SHARED_SECRET_USED_AS_KEY"}, no_kdf)


# ---------------------------------------------------------------- planted flaws: Java, JavaScript
JS_CIPHER = re.compile(r"(?m)^([ \t]*)(?:const|let|var)\s+\w+\s*=\s*((?:\w+\.)?createCipheriv\s*\(\s*"
                       r"[^(),]+,\s*([^(),]+),\s*(\w+)\s*(?:,[^()]*)?\))[^\n]*;[ \t]*$")
JS_ALGORITHMS = re.compile(r"(\bverify\s*\(\s*([\w.]+)\s*,[^;]{0,200}?algorithms\s*:\s*)\[[^\]]*\]")
JS_CATCH = re.compile(r"catch\s*(?:\(\s*\w+[^)]*\))?\s*\{")
JAVA_INIT = re.compile(r"(?m)^([ \t]*)(\w+)\.init\s*\(\s*(?:\w+\.)?ENCRYPT_MODE\s*,[^;]*;[ \t]*$")


def other_flaws(path: str, text: str) -> Iterator[tuple[str, set[str], str]]:
    if path.endswith(".java"):
        for m in JAVA_INIT.finditer(text):
            given = m[0].split("(", 1)[1]
            # a third argument that may be an IV; a constant one is another question
            if re.search(r"(?:GCM|Iv)ParameterSpec", text) and given.count(",") >= 2 \
                    and "new byte" not in given and re.search(r"(?i)spec|param|iv|nonce", given):
                name = m[2]
                again = m[0].replace(f"{name}.init", "otherCipher.init", 1).strip()
                yield "second_message", NONCE, (
                    text[:m.end()] + f"\n{m[1]}otherSealed = {name}.doFinal(otherMessage);\n{m[1]}"
                    f"javax.crypto.Cipher otherCipher = javax.crypto.Cipher.getInstance({name}"
                    f".getAlgorithm());\n{m[1]}{again}" + text[m.end():])
        return
    for m in JS_CIPHER.finditer(text):
        if "ecb" not in m[2].lower() and m[4] != "null":
            yield "second_message", NONCE, (text[:m.start()] + f"{m[1]}const otherCipher = {m[2]};\n"
                                            + text[m.start():])
    for m in JS_ALGORITHMS.finditer(text):
        yield "token_picks", {"TOKEN_ALGORITHM_FROM_TOKEN"}, (
            text[:m.start()] + f"{m[1]}[jwt.decode({m[2]}, {{ complete: true }}).header.alg]"
            + text[m.end():])
    for m in re.finditer(r"\bsetAuthTag\s*\(", text):
        given = re.search(r"\.update\s*\(\s*(\w+)\s*[,)]", text[m.end():m.end() + 400])
        handler = JS_CATCH.search(text, m.end(), m.end() + 800)
        between = text[m.end():handler.start()] if handler else ""
        depth = 0
        for sign in re.sub(r"[^{}]", "", between)[:-1]:  # the last brace closes the `try` itself
            depth += 1 if sign == "{" else -1
            if depth < 0:
                break
        if given and handler and depth >= 0 and ".final(" in between and "=>" not in between:
            yield "ciphertext_returned", {"UNVERIFIED_DATA_RETURNED"}, (
                text[:handler.end()] + f" return {given[1]}; " + text[handler.end():])


def planted_one(folder: Path, seed: int, limit: int) -> list[dict]:
    warnings.simplefilter("ignore")
    scanner, places = service(), {}
    for path, text in read(folder).items():
        if code_role(path) != "product":
            continue
        try:
            flaws = list(python_flaws(text) if path.endswith(".py") else other_flaws(path, text))
        except (SyntaxError, ValueError, RecursionError):
            continue
        for operator, wanted, new in flaws:
            places.setdefault(operator, []).append((path, wanted, text, new))
    out = []
    for operator, group in sorted(places.items()):
        for path, wanted, text, new in random.Random(f"{seed}-{folder.name}-{operator}").sample(
                group, min(limit, len(group))):
            # ast.unparse moves lines, so before and after are compared as counts of one layout
            old = ast.unparse(ast.parse(text)) if path.endswith(".py") else text
            before, after = (Counter(f["reason"] for f in found_in({path: t}, scanner)
                                     if f["reason"] in wanted) for t in (old, new))
            if before.total():  # the author made this mistake already
                continue
            out.append({"package": folder.name, "path": path, "operator": operator,
                        "found": after.total() > before.total(),
                        "text": "" if after.total() else new})
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("what", choices=("scan", "planted"))
    parser.add_argument("folder", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--per-package", type=int, default=2)
    options = parser.parse_args()
    folders = sorted(p for p in options.folder.iterdir() if p.is_dir())
    with ProcessPoolExecutor(4) as pool:
        if options.what == "scan":
            rows = list(pool.map(scan_one, folders, chunksize=2))
            found = [f for r in rows for f in r["found"]]
            print(len(rows), "packages;", sum(r["files"] for r in rows), "files;", sum(
                "crash" in r for r in rows), "crashes;", sum(r.get("all_findings", 0) for r in rows),
                "findings in all;", len(found), "of the new checks")
            print(Counter((f["reason"], f["code"]) for f in found))
        else:
            work = partial(planted_one, seed=options.seed, limit=options.per_package)
            rows = [m for part in pool.map(work, folders, chunksize=2) for m in part]
            for operator in sorted({m["operator"] for m in rows}):
                group = [m for m in rows if m["operator"] == operator]
                print(operator, sum(m["found"] for m in group), "/", len(group))
    options.out.write_text(json.dumps(rows, indent=1, ensure_ascii=False), "utf-8")


if __name__ == "__main__":
    main()
