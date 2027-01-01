"""What surrounds a JavaScript finding: product code or a test, both directions of a cipher, a
key that any visitor of a web page can read."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import PurePosixPath

from ..models import Finding
from ..source_facts import DEMO_SCOPE, EXAMPLE, TEST, TEST_SCOPE, TOOLING, VENDORED
from .program import Program

JS_TEST = re.compile(
    r"(?:^|/)e2e[._-]|(?:^|/)(?:__tests__|__mocks__|__fixtures__|specs?|e2e|cypress|testing|mocks?|"
    r"test-[\w-]+)/|(?:^|/)tests?[._-][^/]*\.[cm]?[jt]sx?$|"
    r"[._-](?:test|tests|spec|e2e|stories|bench|mock)\.[cm]?[jt]sx?$|"
    r"(?:^|/)(?:test|tests|spec|mock|jest\.\w+|vitest\.\w+|karma\.\w+)\.[cm]?[jt]sx?$",
    re.IGNORECASE)
JS_EXAMPLE = re.compile(r"(?:^|/|[._-])(?:examples?|demo|sample|playground|benchmark)"
                        r"\.[cm]?[jt]sx?$", re.IGNORECASE)
BROWSER = re.compile(r"\bdocument\.(?:getElement|querySelector|cookie|createElement)|"
                     r"\blocalStorage\b|\bwindow\.location|from ['\"](?:react|vue|@angular/core|"
                     r"svelte|react-native)['\"]|require\(['\"](?:react|vue)['\"]\)")
REFUSES = re.compile(r"NODE_ENV\s*={2,3}\s*['\"]production['\"][^;]{0,160}?\bthrow\b")
_CALLS_TEST = re.compile(r"^\s*(?:describe|it|test)\(['\"`]", re.MULTILINE)


def code_role(path: str, scope: str, source: str) -> str:
    if VENDORED.search(path):
        return "vendored"
    if TEST.search(path) or JS_TEST.search(path) or TEST_SCOPE.search(scope) \
            or len(_CALLS_TEST.findall(source)) >= 2:
        return "test"
    if EXAMPLE.search(path) or JS_EXAMPLE.search(path) or DEMO_SCOPE.search(scope):
        return "example"
    return "tooling" if TOOLING.search(PurePosixPath(path).as_posix()) else "product"


DECRYPTS = re.compile(r"\bcreateDecipher(?:iv)?\b|\.decrypt\b|secretbox\.open|\bdecrypt\w*\s*\(|"
                      r"createDecipher")


def annotate(program: Program, original: dict[str, str], findings: list[Finding]) -> None:
    normal = {shown: name for name, shown in original.items()}
    # a project that only encrypts speaks the protocol of another system
    elsewhere = len(program.modules) > 1 and not any(
        DECRYPTS.search(m.text) for m in program.modules.values())
    for finding in findings:
        module = program.modules[normal[finding.location.path]]
        facts = finding.evidence["facts"]
        own = code_role(module.path, str(finding.evidence.get("function") or ""), module.text)
        facts["code"] = own if own != "product" else facts["code"]
        if elsewhere and finding.rule_id == "KN001" and facts.get("does") == ["encrypt"]:
            facts["reader"] = "elsewhere"
        if finding.rule_id in ("KN001", "KN006") and "stated" not in facts \
                and REFUSES.search(module.text):
            facts["stated"] = "refused_in_production"
        if facts.pop("_fixed", False):
            facts["input"] = "fixed"
        if finding.rule_id in ("KN001", "KN006") and BROWSER.search(module.text):
            facts["runs_in"] = "browser"


_OUTPUT = re.compile(r"(?:^|/)(?:dist|lib|build|out|esm|cjs|umd|commonjs|bundles?)/")
_FORMATS = {"dist", "lib", "build", "out", "src", "esm", "cjs", "umd", "mjs", "es", "es5", "es6",
            "es2015", "es2020", "commonjs", "module", "node", "web", "browser", "bundle", "bundles"}
_SUFFIX = re.compile(r"(?:\.(?:min|umd|esm|cjs|global|browser|node))*\.[cm]?[jt]sx?$")


def _source_name(path: str) -> tuple[str, ...]:
    """`dist/esm/crypto.js`, `dist/cjs/crypto.cjs` and `src/crypto.ts` are one file of the author."""
    *folders, name = path.split("/")
    if _OUTPUT.search(path) or "src" in folders:
        folders = [f for f in folders if f.lower() not in _FORMATS]
    return (*folders, _SUFFIX.sub("", name))


def one_per_build(findings: list[Finding]) -> list[Finding]:
    """A package ships the same function in several module formats. The mistake is one, so it is
    shown once, with the other places next to it."""
    first: dict[tuple, Finding] = {}
    order: Counter = Counter()
    for finding in findings:
        path, seen = finding.location.path, finding.evidence
        kind = (finding.rule_id, *seen["reason_codes"], str(seen["api"]).split(".")[-1],
                str(seen.get("function") or ""), seen["facts"]["code"])
        order[path, kind] += 1
        key = (_source_name(path.replace("\\", "/")), kind, order[path, kind])
        if key in first:
            first[key].evidence.setdefault("also_in", []).append(f"{path}:{finding.location.line}")
        else:
            first[key] = finding
    return list(first.values())
