"""Build the report, the study guide and the one-page summary: python docs/report/build_docx.py

BAO_CAO.md, ON_BAO_VE.md and TOM_TAT.md each become a .docx and a .pdf. The talk in ON_BAO_VE.md is
copied from the speaker notes of BAO_VE.pptx, so build the slides first.

Needs pandoc, python-docx, python-pptx, LibreOffice (soffice) and pdftotext.
"""

import re
import subprocess
import unicodedata
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT, WD_TAB_LEADER
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from pptx import Presentation

HERE = Path(__file__).parent
WIDTH = 9360  # table width in DXA: A4 minus margins


def column_widths(rows: list[list[str]]) -> list[int]:
    """Share the width by text length, but never below the longest word of a column."""
    columns = list(zip(*rows, strict=True))
    need = [max(len(w) for c in col
                for w in (c.replace("-", "- ").split() or [""])) * 118 + 230 for col in columns]
    load = [sum(len(c) for c in col) ** 0.75 + 1 for col in columns]
    if sum(need) >= WIDTH:
        return [int(WIDTH * n / sum(need)) for n in need]
    spare = WIDTH - sum(need)
    return [int(n + spare * x / sum(load)) for n, x in zip(need, load, strict=True)]


def element(tag: str, **attrs: str):
    node = OxmlElement(tag)
    for key, value in attrs.items():
        node.set(qn(f"w:{key}"), value)
    return node


def style_fonts(doc) -> None:
    sizes = {"Normal": 11.5, "Body Text": 11.5, "First Paragraph": 11.5, "Compact": 11.5,
             "Title": 22, "Subtitle": 13, "Heading 1": 16, "Heading 2": 13, "Heading 3": 11.5,
             "Image Caption": 10.5}
    for name, size in sizes.items():
        style = next(s for s in doc.styles if s.name.lower() == name.lower())
        style.font.name, style.font.size = "Times New Roman", Pt(size)
        fonts = style.element.get_or_add_rPr().get_or_add_rFonts()
        for key in list(fonts.attrib):
            if "Theme" in key:
                del fonts.attrib[key]
        for part in ("ascii", "hAnsi", "cs", "eastAsia"):
            fonts.set(qn(f"w:{part}"), "Times New Roman")
        if name.startswith(("Heading", "Title", "Subtitle")):
            style.font.color.rgb = RGBColor(0x1F, 0x3A, 0x4D)
            style.paragraph_format.keep_with_next = True
            style.paragraph_format.space_after = Pt(6)
        if name in ("Body Text", "First Paragraph"):
            style.paragraph_format.line_spacing = 1.15
            style.paragraph_format.space_after = Pt(6)
        if name == "Heading 1":
            style.paragraph_format.space_before = Pt(18)
        if name == "Heading 2":
            style.paragraph_format.space_before = Pt(12)
        if name == "Heading 3":
            style.paragraph_format.space_before = Pt(9)
            style.paragraph_format.space_after = Pt(2)
        if name == "Image Caption":
            style.font.italic = True
            style.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
            style.paragraph_format.space_after = Pt(10)


def format_code_and_figures(doc) -> None:
    for paragraph in doc.paragraphs:
        code = paragraph.style.name == "Source Code"
        for run in paragraph.runs:
            if code or run.style.name == "Verbatim Char":
                run.font.name = "Courier New"
                run.font.size = Pt(9 if code else 10)
        if code:
            paragraph.paragraph_format.space_after = Pt(8)
            paragraph.paragraph_format.left_indent = Cm(0.3)
            paragraph._p.pPr.find(qn("w:spacing")).addprevious(  # schema order
                element("w:shd", val="clear", color="auto", fill="F3F5F4"))
        if paragraph.text.startswith(("Ngắn. ", "Sâu hơn. ")):  # a question stays on one page
            paragraph.paragraph_format.keep_with_next = True
        if paragraph._p.findall(".//" + qn("w:drawing")):
            paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
            paragraph.paragraph_format.keep_with_next = True
            paragraph.paragraph_format.space_before = Pt(10)


def headings(doc) -> list:
    """Level one, plus the parts of the two design chapters (6 and 9) or the groups of questions."""
    questions = {"Mật mã", "Thiết kế", "Phân tích chương trình và gói tin", "Số liệu",
                 "LLM và học máy", "Giới hạn và phần tự làm"}
    return [p for p in doc.paragraphs if p.style.name.lower() == "heading 1"
            or p.style.name.lower() == "heading 2"
            and (p.text.startswith(("6.", "9.")) or p.text in questions)]


def add_contents(doc, pages: dict[str, int]) -> None:
    """A static table of contents, so no reader has to refresh a field first."""
    first = headings(doc)[0]
    title = first.insert_paragraph_before("Mục lục")
    title.runs[0].font.size, title.runs[0].font.bold = Pt(14), True
    title.paragraph_format.space_before = Pt(12)
    for heading in headings(doc):
        line = first.insert_paragraph_before(f"{heading.text}\t{pages.get(heading.text, 1)}")
        line.paragraph_format.tab_stops.add_tab_stop(
            Cm(16.5), WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.DOTS)
        line.paragraph_format.space_after = Pt(0)
        line.runs[0].font.size = Pt(11)
        line.paragraph_format.keep_with_next = False
        if heading.style.name.lower() == "heading 2":
            line.paragraph_format.left_indent = Cm(0.7)
            line.runs[0].font.size = Pt(10)
    first.paragraph_format.page_break_before = len(headings(doc)) > 20


def render(name: str) -> dict[str, int]:
    """Write the PDF and return the page of each heading listed in the contents."""
    subprocess.run(["soffice", "--headless", "--convert-to", "pdf", "--outdir", str(HERE),
                    str(HERE / f"{name}.docx")], check=True, capture_output=True)
    text = subprocess.run(["pdftotext", "-layout", str(HERE / f"{name}.pdf"), "-"], check=True,
                          capture_output=True, text=True).stdout

    def key(value: str) -> str:
        return "".join(unicodedata.normalize("NFKD", value).split())

    lines = [(number, key(line)) for number, page in enumerate(text.split("\f"), 1)
             for line in page.splitlines()]
    return {h.text: next((n for n, line in lines if line == key(h.text)), 0)
            for h in headings(Document(str(HERE / f"{name}.docx")))}


def copy_talk() -> None:
    """Put the speaker notes of the main slides, the ones with a clock, into the study guide."""
    parts = []
    for number, slide in enumerate(Presentation(str(HERE / "BAO_VE.pptx")).slides, 1):
        notes = slide.notes_slide.notes_text_frame.text.strip() if slide.has_notes_slide else ""
        if notes.startswith("["):
            clock, said = notes[1:].split("] ", 1)
            title = slide.shapes[0].text_frame.text  # build_slides.js adds the title first
            parts.append(f"## Trang {number}. {title}\n\n**[{clock}]** {said}")
    path = HERE / "ON_BAO_VE.md"
    text = path.read_text(encoding="utf-8")
    talk = "<!-- talk:start -->\n\n" + "\n\n".join(parts) + "\n\n<!-- talk:end -->"
    path.write_text(re.sub(r"<!-- talk:start -->.*<!-- talk:end -->", lambda _: talk, text,
                           flags=re.DOTALL), encoding="utf-8")


def main() -> None:
    copy_talk()
    for name in ("BAO_CAO", "ON_BAO_VE"):
        build(name, {})
        pages = render(name)
        assert all(pages.values()), pages
        build(name, pages)
        assert render(name) == pages
    build("TOM_TAT", None)
    render("TOM_TAT")


def one_page(doc) -> None:
    """Smaller type for the summary, which must fit one A4 page."""
    for name, size in (("Title", 18), ("Subtitle", 11), ("Heading 1", 12.5), ("Body Text", 10.5),
                       ("First Paragraph", 10.5), ("Compact", 10.5)):
        style = next(s for s in doc.styles if s.name.lower() == name.lower())
        style.font.size = Pt(size)
        style.paragraph_format.space_before = Pt(7 if name == "Heading 1" else 0)
        style.paragraph_format.space_after = Pt(3)
        style.paragraph_format.line_spacing = 1.0
    for paragraph in doc.paragraphs:
        if paragraph._p.findall(".//" + qn("w:drawing")):
            paragraph.paragraph_format.space_before = Pt(3)
            paragraph.paragraph_format.keep_with_next = False


def build(name: str, pages: dict[str, int] | None) -> None:
    """Without pages there is no table of contents and the page is set tight."""
    out = HERE / f"{name}.docx"
    subprocess.run(["pandoc", str(HERE / f"{name}.md"), "-o", str(out),
                    "--resource-path", str(HERE)], check=True)
    doc = Document(str(out))
    style_fonts(doc)
    format_code_and_figures(doc)
    if pages is None:
        one_page(doc)
    else:
        add_contents(doc, pages)
    size, margin = (10, 2.2) if pages is not None else (9.5, 1.5)
    for section in doc.sections:
        section.page_width, section.page_height = Cm(21), Cm(29.7)
        section.left_margin = section.right_margin = Cm(2.25)
        section.top_margin = section.bottom_margin = Cm(margin)
        section.header_distance = section.footer_distance = Cm(1.1)
        section.gutter = 0
        foot = section.footer.paragraphs[0]
        foot.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = foot.add_run()
        for node in (element("w:fldChar", fldCharType="begin"), element("w:instrText"),
                     element("w:fldChar", fldCharType="end")):
            if node.tag == qn("w:instrText"):
                node.text = "PAGE"
            run._r.append(node)
    for table in doc.tables:
        widths = column_widths([[c.text for c in row.cells] for row in table.rows])
        props = table._tbl.tblPr
        for tag in ("w:tblW", "w:tblLayout", "w:tblBorders", "w:tblCellMar"):
            for old in props.findall(qn(tag)):
                props.remove(old)
        borders = element("w:tblBorders")
        for side in ("top", "left", "bottom", "right", "insideH", "insideV"):
            borders.append(element(f"w:{side}", val="single", sz="4", space="0", color="9AA5AD"))
        look = props.find(qn("w:tblLook"))
        for node in (element("w:tblW", w=str(sum(widths)), type="dxa"), borders,
                     element("w:tblLayout", type="fixed")):
            look.addprevious(node) if look is not None else props.append(node)
        order = ["tblStyle", "tblW", "jc", "tblInd", "tblBorders", "tblLayout", "tblCellMar",
                 "tblLook", "tblCaption"]
        for node in sorted(props, key=lambda n: order.index(n.tag.split("}")[1])):
            props.append(node)
        for column, width in zip(table._tbl.tblGrid.findall(qn("w:gridCol")), widths, strict=True):
            column.set(qn("w:w"), str(width))
        for index, row in enumerate(table.rows):
            row_props = row._tr.get_or_add_trPr()
            row_props.append(element("w:cantSplit"))
            if index == 0 and row_props.find(qn("w:tblHeader")) is None:
                row_props.append(element("w:tblHeader"))
            for cell, width in zip(row.cells, widths, strict=True):
                cell.width = width * 635
                if index == 0:
                    cell._tc.get_or_add_tcPr().append(
                        element("w:shd", val="clear", color="auto", fill="E3EAEE"))
                for paragraph in cell.paragraphs:
                    paragraph.paragraph_format.space_before = Pt(size / 5)
                    paragraph.paragraph_format.space_after = Pt(size / 5)
                    for run in paragraph.runs:
                        run.font.size = Pt(size)
                        run.font.bold = True if index == 0 else run.font.bold
    # pandoc writes these elements out of schema order
    for node in list(doc.element.body.iter(qn("w:pStyle"))):
        node.getparent().insert(0, node)
    settings = doc.settings.element
    for tag in ("w:zoom", "w:embedSystemFonts", "w:proofState"):
        for node in settings.findall(qn(tag)):
            settings.remove(node)
    doc.save(str(out))


if __name__ == "__main__":
    main()
