"""The guides are read more often than the code, so they are checked against it."""

from __future__ import annotations

import json
import re
from dataclasses import replace
from pathlib import Path
from urllib.parse import unquote

import pytest

from keynonce_guard import cli
from keynonce_guard.app import create_app
from keynonce_guard.config import Settings

ROOT = Path(__file__).resolve().parents[1]
DOCS = [ROOT / "README.md", *(ROOT / "docs" / name for name in
        ("README.md", "USER_GUIDE.md", "API.md", "DEMO_SCRIPT.md", "TRACEABILITY.md", "RULES.md",
         "PLAN.md", "evidence/CHI_TIET_PHEP_DO.md"))]


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def prose(text: str) -> str:
    """The text without fenced code blocks."""
    return re.sub(r"^```.*?^```", "", text, flags=re.MULTILINE | re.DOTALL)


def slug(heading: str) -> str:
    """The anchor GitHub gives a heading."""
    plain = re.sub(r"[`*]", "", heading).strip().lower()
    return re.sub(r"[^\w\- ]", "", plain).replace(" ", "-")


def anchors(path: Path) -> set[str]:
    text = prose(path.read_text("utf-8"))
    return {slug(h) for h in re.findall(r"^#{1,6} (.+)$", text, re.MULTILINE)}


def subcommands() -> set[str]:
    source = Path(cli.__file__).read_text(encoding="utf-8")
    return set(re.findall(r"sub\.add_parser\(\s*\"([a-z-]+)\"", source))


def test_every_command_is_in_the_user_guide() -> None:
    guide = read("docs/USER_GUIDE.md")
    missing = {c for c in subcommands() if not re.search(rf"keynonce-guard {c}(?![\w-])", guide)}
    assert not missing


def test_guides_name_no_command_that_does_not_exist() -> None:
    known = subcommands()
    for path in DOCS[:5]:
        used = set(re.findall(r"keynonce-guard ([a-z][a-z-]+)", path.read_text("utf-8")))
        assert used <= known, path


def test_every_route_is_in_the_api_document(tmp_path: Path) -> None:
    schema = create_app(replace(Settings.from_env(), db_path=tmp_path / "guides.db")).openapi()
    routes = {(method.upper(), path) for path, item in schema["paths"].items() for method in item}
    documented = set()
    for line in read("docs/API.md").splitlines():
        if row := re.match(r"\| `?(GET|POST)`? \| (.+?) \|", line):
            for path in re.findall(r"`(/[^`?\s]*)", row[2]):
                documented.add((row[1], path))
    assert routes == documented


@pytest.mark.parametrize("path", DOCS, ids=lambda p: str(p.relative_to(ROOT)))
def test_relative_links_and_anchors_open(path: Path) -> None:
    for target in re.findall(r"\]\(([^)\s]+)\)", prose(path.read_text("utf-8"))):
        if re.match(r"[a-z]+:", target):
            continue
        name, _, anchor = unquote(target).partition("#")
        file = (path.parent / name).resolve() if name else path
        assert file.exists(), target
        if anchor:
            assert anchor in anchors(file), target


def test_user_guide_contents_match_its_headings() -> None:
    text = prose(read("docs/USER_GUIDE.md"))
    contents = re.findall(r"^( *)- \[(\d.*?)\]\(#", text, re.MULTILINE)
    headings = re.findall(r"^(#{2,3}) (\d.*)$", text, re.MULTILINE)
    assert [(len(i) // 2 + 2, t) for i, t in contents] == [(len(h), t) for h, t in headings]
    top = [int(t.split(".")[0]) for h, t in headings if h == "##"]
    assert top == list(range(1, len(top) + 1))


def evidence(name: str) -> dict:
    return json.loads(read(f"docs/evidence/{name}.json"))


def blind_numbers() -> dict[str, tuple[str, str]]:
    """Planted errors found and findings that are real, for every part measured blind."""
    python = evidence("held-out-benchmark")["sets"]["H"]["mutation_in_scope"]["frozen_analyzer"]
    weak = evidence("exploitability")["all_rounds"]
    wire = evidence("blackbox-captures")["blind_total"]
    capture = evidence("blind-exploitability")["last_code_measured"]
    java, js = evidence("blind-java-round-3"), evidence("blind-js-round-3")["results"]
    posture = evidence("blind-posture-round-2")
    planted = java["recall_planted"]["zeros"]["in_scope_key_and_nonce"]
    js_planted, js_real = js["recall_planted"]["zeros_nonce+key"], js["precision"]["real_weakness_open"]
    found = sum(n for k, n in posture["planted"]["by_operator"].items() if k.endswith("detected"))
    read_by_hand = posture["read_by_hand"]["total"]
    real = java["precision"]["real_weakness"]
    return {
        "Python": (f"{python['detected']}/{python['total']}",
                   f"{weak['really_exploitable']}/{weak['claimed_exploitable']}"),
        "PCAP": (f"{wire['found']:,}/{wire['expected']:,}".replace(",", "."),
                 f"{capture['really_exploitable']}/{capture['claimed_exploitable']}"),
        "Java": (f"{planted['hits']}/{planted['total']}", f"{real['hits']}/{real['total']}"),
        "JavaScript": (f"{js_planted['hit']}/{js_planted['of']}", f"{js_real['hit']}/{js_real['of']}"),
        "Hạ tầng": (f"{found}/{posture['planted']['sites']}",
                    f"{read_by_hand['likely_real']}/{read_by_hand['likely']}"),
    }


@pytest.mark.parametrize("part", ["Python", "PCAP", "Java", "JavaScript", "Hạ tầng"])
def test_blind_results_are_the_stored_ones(part: str) -> None:
    readme = next(line for line in read("README.md").splitlines()
                  if re.match(rf"\| {part}\b.*\d+/\d+", line))
    for number in blind_numbers()[part]:
        assert number in readme
