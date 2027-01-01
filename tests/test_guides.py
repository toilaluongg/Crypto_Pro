"""The guides are read more often than the code, so they are checked against it."""

from __future__ import annotations

import json
import re
from dataclasses import replace
from itertools import pairwise
from pathlib import Path
from urllib.parse import unquote

import pytest

from keynonce_guard import cli
from keynonce_guard.app import create_app
from keynonce_guard.assessment import CONTROLS
from keynonce_guard.config import Settings

ROOT = Path(__file__).resolve().parents[1]
DOCS = [ROOT / "README.md", *(ROOT / "docs" / name for name in
        ("README.md", "USER_GUIDE.md", "API.md", "DEMO_SCRIPT.md", "TRACEABILITY.md", "RULES.md",
         "PLAN.md", "evidence/CHI_TIET_PHEP_DO.md", "report/BAO_CAO.md", "report/ON_BAO_VE.md",
         "report/TOM_TAT.md"))]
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
    section = REPORT.split("## 11.2.")[1].split("## 11.3.")[0]
    row = next(line for line in section.splitlines() if re.match(rf"\| {part}\b", line))
    readme = next(line for line in read("README.md").splitlines()
                  if re.match(rf"\| {part}\b.*\d+/\d+", line))
    for number in blind_numbers()[part]:
        assert number in row
        assert number in readme


def test_speed_table_is_the_stored_one() -> None:
    results = evidence("performance")["results"]
    section = REPORT.split("**Tốc độ.**")[1].split("## 11.5.")[0]
    for name, kind in (("Mã nguồn Python", "source"), ("PCAP", "capture"),
                       ("Telemetry", "telemetry"), ("Gói phát hành", "assessment")):
        row = next(line for line in section.splitlines() if line.startswith(f"| {name}"))
        assert f"| {results[kind]['seconds_median']} giây |".replace(".", ",") in row
        assert f"| {results[kind]['peak_mb_median']} MB |" in row


def test_pipeline_table_matches_the_checks() -> None:
    table = REPORT.split("**Cả pipeline trong một bảng.**")[1].split("## 6.4.")[0]
    requirement = {c.control_id: c.sr for c in CONTROLS}
    seen = set()
    for controls, needs in re.findall(r"\| ([C\d, ]+) \| ([SR\d, -]+) \|$", table, re.MULTILINE):
        named = controls.split(", ")
        assert {requirement[c] for c in named} == set(needs.split(", "))
        seen |= set(named)
    assert seen == set(requirement)


def test_figures_are_numbered_in_order_and_exist() -> None:
    figures = re.findall(r"^!\[Hình (\d+)\. .*?\]\((.+?)\)", REPORT, re.MULTILINE)
    assert [int(n) for n, _ in figures] == list(range(1, len(figures) + 1))
    assert all((ROOT / "docs/report" / path).is_file() for _, path in figures)
    assert all(int(n) <= len(figures) for n in re.findall(r"Hình (\d+)", REPORT))


def test_talk_fits_fifteen_minutes_and_is_the_one_in_the_study_guide() -> None:
    notes = re.findall(r'"(\[\d+:\d\d–\d+:\d\d\] (?:[^"\\]|\\.)*)"', read("docs/report/build_slides.js"))
    clocks = [re.findall(r"\d+:\d\d", note)[:2] for note in notes]
    assert len(notes) == 14
    assert clocks[0][0] == "0:00"
    assert clocks[-1][1] == "15:00"
    assert all(before[1] == after[0] for before, after in pairwise(clocks))
    assert sum(len(note.split()) for note in notes) <= 1800
    guide = read("docs/report/ON_BAO_VE.md")
    for note in notes:
        assert note.split("] ", 1)[1] in guide


def test_study_guide_points_at_real_files() -> None:
    guide = read("docs/report/ON_BAO_VE.md")
    named = re.findall(r"`((?:src|docs|scripts|examples)/[^`\s]+)`", guide)
    assert len(named) > 30
    assert [name for name in named if not (ROOT / name).exists()] == []


@pytest.mark.parametrize("name", ["ON_BAO_VE.md", "TOM_TAT.md", "build_slides.js"])
def test_short_documents_quote_the_stored_numbers(name: str) -> None:
    numbers = blind_numbers()
    code = [numbers[part][0].split("/") for part in ("Python", "Java", "JavaScript")]
    caught, planted = (sum(int(pair[i]) for pair in code) for i in (0, 1))
    text = read(f"docs/report/{name}")
    # The deck says the total in words, in the notes of the results slide.
    assert f"{caught}/{planted}" in text or f"{caught} trên {planted}" in text
    assert numbers["PCAP"][0] in text


LATEX = ROOT / "docs/report/latex"


def test_report_tables_are_numbered_and_have_captions() -> None:
    lines = re.sub(r"```.*?```", "", REPORT, flags=re.DOTALL).split("\n")
    starts = [i for i, line in enumerate(lines)
              if line.startswith("|") and not lines[i - 1].startswith("|")]
    for number, i in enumerate(starts, 1):
        assert re.match(rf"\*\*Bảng {number}\.\*\* .+\.$", lines[i - 2]), lines[i]


def test_latex_report_says_what_the_markdown_says() -> None:
    """latex/chuong is generated; this fails when BAO_CAO.md was edited and not rebuilt."""
    index = (LATEX / "chuong/noi-dung.tex").read_text(encoding="utf-8")
    files = re.findall(r"\\input\{(chuong/[\w-]+)\}", index)
    tex = "".join((LATEX / f"{name}.tex").read_text(encoding="utf-8") for name in files)
    tex = tex.replace(r"\allowbreak{}", "")
    body = REPORT.split("# Tài liệu tham khảo")[0].split("---\n", 2)[2]
    assert tex.count(r"\begin{longtable}") == body.count("\n**Bảng ")
    assert tex.count(r"\begin{figure}") == body.count("![Hình ")
    body = re.sub(r"(?m)^#+ [\d.]+ |(Hình|Bảng|[Mm]ục) \d+(\.\d+)?|\[\d+\]|!\[.*|width=\S+", "", body)
    numbers = set(re.findall(r"(?<![\d.^(])\d+(?:[.,/]\d+)+", body))
    assert len(numbers) > 100
    assert not {n for n in numbers if n not in tex}


def test_bibliography_has_the_same_sources_as_the_report() -> None:
    listed = re.findall(r"(?m)^(\d+)\. (.*)", REPORT.split("# Tài liệu tham khảo")[1])
    entries = re.split(r"(?m)^@", (LATEX / "refs.bib").read_text(encoding="utf-8"))[1:]
    assert len(listed) == len(entries)
    for (number, source), entry in zip(listed, entries, strict=True):
        for place in re.findall(r"10\.\d{4}/\S+[^.\s]|github\.com/[\w/-]+|arXiv:([\d.]+)", source):
            assert place in entry, number
        for year in re.findall(r"(?<![\d.-])20[012]\d(?![\d.-])", source):
            assert year in entry, number


def test_cover_keeps_personal_details_out_of_the_repository() -> None:
    cover = (LATEX / "thongtin.tex").read_text(encoding="utf-8")
    for field in ("hocvien", "mahocvien", "lop", "giangvien"):
        assert re.search(rf"\\renewcommand\{{\\{field}\}}\{{\[.*\]\}}", cover), field
    assert "thongtin-rieng.tex" in (ROOT / ".gitignore").read_text(encoding="utf-8")
