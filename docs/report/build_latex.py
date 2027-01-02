"""Build the course report, BAO_CAO.pdf, with LaTeX: python docs/report/build_latex.py [--zip FILE]

BAO_CAO.md is the one place where the text is edited. This script turns it into latex/chuong/*.tex;
the other files in latex/ are written by hand. Run build_figures.js first, for the vector figures.

Needs pandoc 3, latexmk, XeLaTeX and biber. With --zip it also packs a project for Overleaf.
"""

import argparse
import itertools
import json
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

HERE = Path(__file__).parent
LATEX = HERE / "latex"
NOTE = "% Sinh từ BAO_CAO.md bằng build_latex.py. Sửa ở đó, không sửa ở đây.\n\n"


def raw(tex: str) -> str:
    return f"`{tex}`{{=latex}}"


def bibliography_keys() -> list[str]:
    return re.findall(r"^@\w+\{(\w+),", (LATEX / "refs.bib").read_text("utf-8"), re.MULTILINE)


def link_references(text: str, keys: list[str], figures: dict[str, str]) -> str:
    """Turn "mục 9.4", "Hình 3", "Phụ lục A" and "[11]" into live references."""

    def section(match: re.Match[str]) -> str:
        if match[2] == "24":  # section 24 of the assignment, not of this report
            return match[0]
        out, said = "", False
        for part in re.split(r"(, | và )", match[2]):
            if not part[0].isdigit():
                out += part
            elif "." in part:
                out += ("" if said else f"{match[1]} ") + raw(rf"\muc{{{part}}}")
                said = True
            else:
                out += raw(rf"\chuong{{{part}}}")
        return out

    number = r"\d+(?:\.\d+)?"
    text = re.sub(rf"\b([Mm]ục) ({number}(?:, {number})*(?: và \d+\.\d+)?)(?![\d%])", section, text)
    text = re.sub(
        r"\((\d\.\d+(?:, \d\.\d+)*)\)",
        lambda m: "(" + ", ".join(raw(rf"\muc{{{n}}}") for n in m[1].split(", ")) + ")",
        text,
    )
    text = re.sub(r"\bPhụ lục ([A-D])\b", lambda m: raw(rf"\phuluc{{{m[1]}}}"), text)
    text = re.sub(r"\bHình (\d+)\b", lambda m: raw(rf"\hinh{{{figures[m[1]]}}}"), text)
    return re.sub(r"\[(\d+)\](?!\()", lambda m: raw(rf"\cite{{{keys[int(m[1]) - 1]}}}"), text)


def prepare(markdown: str) -> str:
    """Markdown that pandoc can turn into a book: captions, labels and references."""
    markdown = markdown.split("---\n", 2)[2]
    figures = dict(re.findall(r"!\[Hình (\d+)\..*?\]\(figures/([\w-]+)\.png\)", markdown))
    keys, out = bibliography_keys(), []
    caption = None
    fence = False
    for line in markdown.split("\n"):
        if line.startswith("```"):
            fence = not fence
        if fence or line.startswith("```"):
            out.append(line)
            continue
        if line.startswith("# Tài liệu tham khảo"):
            break
        if figure := re.match(r"!\[Hình \d+\. (.*)\]\(figures/([\w-]+)\.png\)", line):
            out.append(
                f"![{link_references(figure[1], keys, figures)}]({figure[2]}.pdf)"
                f"{{#fig:{figure[2]} width=100%}}"
            )
            continue
        if table := re.match(r"\*\*Bảng (\d+)\.\*\* (.*)\.$", line):
            caption = f"Table: {table[2]} NHAN{table[1]}"
            continue
        if caption and not line.startswith("|") and out[-1].startswith("|"):
            out += ["", caption]
            caption = None
        if heading := re.match(r"(#+) (?:(\d+(?:\.\d+)?)\. |Phụ lục ([A-D])\. )?(.*)", line):
            marks, number, letter, title = heading.groups()
            name = (
                f"app:{letter}" if letter else f"ch:{number}" if marks == "#" else f"sec:{number}"
            )
            out.append(
                f"{marks} {title} " + (f"{{#{name}}}" if number or letter else "{.unnumbered}")
            )
            continue
        if line.startswith("**Mục này") or "Mục này chỉ nêu" in line:
            line = line.replace("Mục này", "Chương này")
        quotes = itertools.cycle("“”")
        parts = re.split(r"(`[^`]*`)", line)  # inline code stays as it is
        out.append(
            "".join(
                p
                if p.startswith("`")
                else link_references(re.sub('"', lambda _, q=quotes: next(q), p), keys, figures)
                for p in parts
            )
        )
    return "\n".join(out)


def plain(node) -> str:
    """The text of a pandoc node, as long as it will look on the page."""
    if isinstance(node, list):
        return "".join(plain(n) for n in node)
    if not isinstance(node, dict):
        return ""
    kind, content = node.get("t"), node.get("c")
    if kind == "Str":
        return content
    if kind in ("Space", "SoftBreak"):
        return " "
    if kind == "Code":
        return content[1]
    if kind == "RawInline":
        return "9.99" if "muc" in content[1] else "[99]" if "cite" in content[1] else "Chương 99"
    return plain(content) if isinstance(content, list) else ""


def breakable(code: str) -> str:
    """Inline code that may break after a separator, so that paths do not run into the margin."""
    special = {
        "\\": r"\textbackslash{}",
        "{": r"\{",
        "}": r"\}",
        "_": r"\_",
        "%": r"\%",
        "&": r"\&",
        "#": r"\#",
        "$": r"\$",
        "^": r"\textasciicircum{}",
        "~": r"\textasciitilde{}",
        "-": "-",
        "'": r"\textquotesingle{}",
        '"': '"',
    }
    tex = ""
    for i, char in enumerate(code):
        tex += special.get(char, char)
        if char in "/_.:=-,(" and 0 < i < len(code) - 1:
            tex += r"\allowbreak{}"
    return rf"\ma{{{tex}}}"


WIDE = 6  # tables with more columns than this are turned sideways
SHORT = 7  # tables with at most this many rows stay on one page


def widths(rows: list[list[str]]) -> list[float]:
    """Share the width by text length, but never below the longest word of a column."""
    columns = list(zip(*rows, strict=True))
    need = [
        max(len(w) for cell in col for w in re.split(r"[\s/_\-,(]+", cell) or [""]) + 1.6
        for col in columns
    ]
    for i, col in enumerate(columns):  # two codes such as "SR-01, SR-02" on a line
        if any(re.match(r"[A-Z]{2}.?\d+, [A-Z]{2}", cell) for cell in col):
            need[i] = max(need[i], 14)
    load = [sum(len(c) for c in col) ** 0.8 + 1 for col in columns]
    line = (140 if len(columns) > WIDE else 92) - 1.5 * len(
        columns
    )  # characters of a table line at this size
    if sum(need) >= line:
        return [n / sum(need) for n in need]
    spare = line - sum(need)
    return [(n + spare * x / sum(load)) / line for n, x in zip(need, load, strict=True)]


def keep_together(blocks: list) -> list:
    """Ask for room before a heading or an opening line, so that its table is on the same page."""
    out: list = []
    for i, block in enumerate(blocks):
        ahead = [b["t"] for b in blocks[i + 1 : i + 3]]
        opens = (
            block["t"] == "Header"
            and block["c"][0] > 1
            and "Table" in ahead
            or block["t"] == "Para"
            and ahead[:1] == ["Table"]
        )
        if opens and not (
            out and out[-1]["t"] == "Header" and len(out) > 1 and out[-2]["t"] == "RawBlock"
        ):
            table = next(b for b in blocks[i + 1 :] if b["t"] == "Table")
            if len(table["c"][2]) > WIDE:  # it has a page of its own
                out.append(block)
                continue
            rows = [
                [plain(cell[4]) for cell in row[1]] for body in table["c"][4] for row in body[3]
            ]
            shares = widths(rows)
            tall = [
                max(len(cell) // (share * 88) + 1 for cell, share in zip(row, shares, strict=True))
                for row in rows
            ]
            lines = sum(tall if len(rows) <= SHORT else tall[:2])
            room = f"{min(lines * 14 + len(rows) * 4 + 110, 480):.0f}pt"
            out.append({"t": "RawBlock", "c": ["latex", rf"\Needspace*{{{room}}}"]})
        out.append(block)
    return out


def walk(node):
    """Rewrite code and tables in place of pandoc's defaults."""
    if isinstance(node, list):
        return [walk(n) for n in node]
    if not isinstance(node, dict) or "t" not in node:
        return node
    kind = node["t"]
    if kind == "Code":
        return {"t": "RawInline", "c": ["latex", breakable(node["c"][1])]}
    if kind == "CodeBlock":
        return {
            "t": "RawBlock",
            "c": ["latex", "\\begin{khoima}\n" + node["c"][1] + "\n\\end{khoima}"],
        }
    if kind == "Table":
        attr, caption, specs, head, bodies, foot = node["c"]
        lines = [*head[1], *(row for body in bodies for row in body[3])]
        shares = widths([[plain(cell[4]) for cell in row[1]] for row in lines])
        specs = [
            [spec[0], {"t": "ColWidth", "c": share}]
            for spec, share in zip(specs, shares, strict=True)
        ]
        for row in head[1]:
            for cell in row[1]:
                for block in cell[4]:
                    block["c"] = [{"t": "Strong", "c": block["c"]}]
        table = {"t": "Table", "c": [attr, walk(caption), specs, walk(head), walk(bodies), foot]}
        if len(specs) <= WIDE:
            return table
        begin, end = (
            {"t": "RawBlock", "c": ["latex", rf"\{word}{{landscape}}"]} for word in ("begin", "end")
        )
        return {"t": "Div", "c": [["", [], []], [begin, table, end]]}
    if "c" in node:
        return {**node, "c": walk(node["c"])}
    return node


def pandoc(source: str, *options: str) -> str:
    return subprocess.run(
        ["pandoc", *options], input=source, check=True, capture_output=True, text=True
    ).stdout


def keep_rows(match: re.Match[str]) -> str:
    """Air between rows, and no page break in a short table or next to either end of a long one."""
    rows = match[0].split(" \\\\\n")[:-1]
    short = len(rows) <= SHORT
    out = ""
    for i, row in enumerate(rows):
        last = i == len(rows) - 1
        tied = not last and (short or i == 0 or i == len(rows) - 2)
        out += (
            row + (r" \\*" if tied else r" \\") + ("" if last else r"\addlinespace[3.5pt]") + "\n"
        )
    return out


def polish(tex: str) -> str:
    """What pandoc's writer has no option for."""
    tex = re.sub(
        r"\\hypertarget\{[^}]*\}\{%\n(\\\w+\*?\{.*\}\\label\{.*?\})\}", r"\1", tex
    )  # headings
    tex = re.sub(
        r"\\hypertarget\{fig:[^}]*\}\{%\n(.*?)\n\}\n(?=\\end\{figure\})",
        r"\1\n",
        tex,
        flags=re.DOTALL,
    )
    tex = re.sub(r" NHAN(\d+)\}", r"}\\label{tab:\1}", tex)
    tex = re.sub(
        r"\\includegraphics\[[^]]*\]\{([\w-]+)\.pdf\}",
        r"\\includegraphics[width=\\linewidth,height=0.8\\textheight,keepaspectratio]{\1}",
        tex,
    )
    tex = tex.replace("\\begin{figure}\n", "\\begin{figure}[!htb]\n")
    # The list of figures gets the first sentence of a caption.
    tex = re.sub(
        r"\\caption\{(.*?)\.( .*)?\}(?=\\label\{fig:)",
        lambda m: rf"\caption[{{{m[1]}}}]{{{m[1]}.{m[2] or ''}}}",
        tex,
    )
    tex = re.sub(r"(?<=\\endlastfoot\n).*?(?=\\end\{longtable\})", keep_rows, tex, flags=re.DOTALL)
    return tex.replace("\u2011", r"\mbox{-}")


def convert() -> dict[str, str]:
    """Every generated file, by name."""
    source = prepare((HERE / "BAO_CAO.md").read_text(encoding="utf-8"))
    document = json.loads(pandoc(source, "-f", "markdown-smart", "-t", "json"))
    chapters: list[tuple[str, list]] = []
    for block in walk(keep_together(document["blocks"])):
        if block["t"] == "Header" and block["c"][0] == 1:
            chapters.append((block["c"][1][0], []))
        chapters[-1][1].append(block)
    files, index, appendix, closing = {}, [], False, False
    for name, blocks in chapters:
        kind, _, number = name.partition(":")
        if kind == "ch":
            file = f"{int(number):02d}"
        elif kind == "app":
            file = f"phu-luc-{number.lower()}"
        else:
            file = "cam-ket" if "trách-nhiệm" in name or "trach-nhiem" in name else "dong-gop"
        tex = polish(
            pandoc(
                json.dumps({**document, "blocks": blocks}),
                "-f",
                "json",
                "-t",
                "latex",
                "--top-level-division=chapter",
                "--wrap=none",
            )
        )
        if kind not in ("ch", "app"):
            tex = re.sub(
                r"\\chapter\*\{(.*?)\}\\label\{.*?\}\n\\addcontentsline.*?\n",
                r"\\addsec{\1}\n",
                tex,
                count=1,
            )
            tex = re.sub(
                r"\\hypertarget\{.*?\}\{%\n\\chapter\*\{(.*?)\}.*?\n(\\addcontents.*?\n)?",
                r"\\addsec{\1}\n",
                tex,
                count=1,
            )
            if not closing:
                index.append(r"\chuongkhongso{Cam kết và nguồn sử dụng}")
                closing = True
        if kind == "app" and not appendix:
            index += [
                r"\cleardoublepage",
                rf"\nocite{{{','.join(bibliography_keys())}}}",
                r"\printbibliography[title={Tài liệu tham khảo}]",
                r"\appendix",
                r"\renewcommand*{\chaptermarkformat}{Phụ lục~\thechapter.\enskip}",
            ]
            appendix = True
        files[f"{file}.tex"] = NOTE + tex
        index.append(rf"\input{{chuong/{file}}}")
    # Cited before anything else, so that the numbers are those of BAO_CAO.md.
    index.insert(0, rf"\nocite{{{','.join(bibliography_keys())}}}")
    files["noi-dung.tex"] = NOTE + "\n".join(index) + "\n"
    return files


def pack(target: Path) -> None:
    """A project that opens on Overleaf, without the private cover file."""
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(LATEX.rglob("*")):
            if path.suffix in (".tex", ".bib") and path.name != "thongtin-rieng.tex":
                archive.write(path, path.relative_to(LATEX))
        for path in sorted((HERE / "figures").glob("*.pdf")):
            archive.write(path, f"figures/{path.name}")


def main() -> None:
    options = argparse.ArgumentParser()
    options.add_argument("--zip", type=Path)
    args = options.parse_args()
    shutil.rmtree(LATEX / "chuong", ignore_errors=True)
    (LATEX / "chuong").mkdir()
    for name, text in convert().items():
        (LATEX / "chuong" / name).write_text(text, encoding="utf-8")
    subprocess.run(
        [
            "latexmk",
            "-xelatex",
            "-interaction=nonstopmode",
            "-halt-on-error",
            "-silent",
            "-outdir=dung",
            "main.tex",
        ],
        cwd=LATEX,
        check=True,
        capture_output=True,
    )
    shutil.copy(LATEX / "dung" / "main.pdf", HERE / "BAO_CAO.pdf")
    if args.zip:
        pack(args.zip)


if __name__ == "__main__":
    main()
