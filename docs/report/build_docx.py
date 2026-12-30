"""Build BAO_CAO.docx and BAO_CAO.pdf from BAO_CAO.md: python docs/report/build_docx.py

Needs pandoc, python-docx, LibreOffice (soffice) and pdftotext.
"""

import subprocess
import unicodedata
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT, WD_TAB_LEADER
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

HERE = Path(__file__).parent
OUT = HERE / "BAO_CAO.docx"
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
             "Title": 22, "Subtitle": 13, "Heading 1": 16, "Heading 2": 13, "Image Caption": 10.5}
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
        if paragraph._p.findall(".//" + qn("w:drawing")):
            paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
            paragraph.paragraph_format.keep_with_next = True
            paragraph.paragraph_format.space_before = Pt(10)


def headings(doc) -> list:
    """Level one, plus the parts of the two design chapters (6 and 9)."""
    return [p for p in doc.paragraphs if p.style.name.lower() == "heading 1"
            or p.style.name.lower() == "heading 2" and p.text.startswith(("6.", "9."))]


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
    first.paragraph_format.page_break_before = True


def render() -> dict[str, int]:
    """Write the PDF and return the page of each heading listed in the contents."""
    subprocess.run(["soffice", "--headless", "--convert-to", "pdf", "--outdir", str(HERE),
                    str(OUT)], check=True, capture_output=True)
    text = subprocess.run(["pdftotext", "-layout", str(HERE / "BAO_CAO.pdf"), "-"], check=True,
                          capture_output=True, text=True).stdout

    def key(value: str) -> str:
        return "".join(unicodedata.normalize("NFKD", value).split())

    lines = [(number, key(line)) for number, page in enumerate(text.split("\f"), 1)
             for line in page.splitlines()]
    return {h.text: next((n for n, line in lines if n > 1 and line == key(h.text)), 0)
            for h in headings(Document(str(OUT)))}


def main() -> None:
    build({})
    pages = render()
    assert all(pages.values()), pages
    build(pages)
    assert render() == pages


def build(pages: dict[str, int]) -> None:
    subprocess.run(["pandoc", str(HERE / "BAO_CAO.md"), "-o", str(OUT),
                    "--resource-path", str(HERE)], check=True)
    doc = Document(str(OUT))
    style_fonts(doc)
    format_code_and_figures(doc)
    add_contents(doc, pages)
    for section in doc.sections:
        section.page_width, section.page_height = Cm(21), Cm(29.7)
        section.left_margin = section.right_margin = Cm(2.25)
        section.top_margin = section.bottom_margin = Cm(2.2)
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
                    paragraph.paragraph_format.space_before = Pt(2)
                    paragraph.paragraph_format.space_after = Pt(2)
                    for run in paragraph.runs:
                        run.font.size = Pt(10)
                        run.font.bold = True if index == 0 else run.font.bold
    # pandoc writes these elements out of schema order
    for node in list(doc.element.body.iter(qn("w:pStyle"))):
        node.getparent().insert(0, node)
    settings = doc.settings.element
    for tag in ("w:zoom", "w:embedSystemFonts", "w:proofState"):
        for node in settings.findall(qn(tag)):
            settings.remove(node)
    doc.save(str(OUT))


if __name__ == "__main__":
    main()
