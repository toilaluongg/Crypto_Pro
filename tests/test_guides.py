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
         "PLAN.md", "evidence/CHI_TIET_PHEP_DO.md", "report/BAO_CAO.md"))]
REPORT = (ROOT / "docs/report/BAO_CAO.md").read_text(encoding="utf-8")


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


def test_report_references_are_cited_and_listed() -> None:
    body, references = prose(REPORT).split("# Tài liệu tham khảo")
    listed = [int(n) for n in re.findall(r"^(\d+)\. ", references, re.MULTILINE)]
    cited = {int(n) for n in re.findall(r"\[(\d{1,2})\](?!\()", body)}
    assert listed == list(range(1, len(listed) + 1))
    assert cited == set(listed)


def test_report_has_the_whole_checklist() -> None:
    table = REPORT.split("# Phụ lục D")[1].split("# Tài liệu tham khảo")[0]
    rows = re.findall(r"^\| (\d+)\. .*? \| (Đạt|Một phần|Chưa) \| \S", table, re.MULTILINE)
    assert [int(n) for n, _ in rows] == list(range(1, 22))


def test_report_quotes_the_stored_e1_and_e6_numbers() -> None:
    hunt = json.loads(read("docs/evidence/hunt-anomaly-comparison.json"))
    row = next(line for line in REPORT.splitlines() if line.startswith("| E6:"))
    for arm in ("rules", "isolation_forest", "nearest_neighbour"):
        m = hunt["synthetic_cases"]["arms"][arm]
        assert f"{m['tp']}/{m['tp'] + m['fn']}" in row
        if m["fp"]:
            assert f"báo nhầm {m['fp']}/{m['fp'] + m['tn']}" in row
    rng = json.loads(read("docs/evidence/rng-evaluation.json"))
    level = rng["statistics_heldout"]["scenario_level"]
    row = next(line for line in REPORT.splitlines() if line.startswith("| E1:"))
    failures, controls = level["tp"] + level["fn"], level["fp"] + level["tn"]
    assert f"{failures} kịch bản lỗi, {controls} đối chứng" in row
    assert f"SP 800-90B {level['tp']}/{failures}, báo nhầm {level['fp']}/{controls}" in row
