#!/usr/bin/env python3
"""paper/build_paper_pdf.py — Build paper/main.pdf and paper/abstract_onepage.pdf from paper/main.md (Prompt 13 D1).

Uses reportlab (pure Python; works without LaTeX/pandoc on Windows).
Preserves exact [PENDING — ...] markers and evidence-class scope banners without modifying text.
"""

from __future__ import annotations

import re
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from reportlab.lib import colors

REPO_ROOT = Path(__file__).resolve().parent.parent


def _md_inline_to_rl(text: str) -> str:
    text = re.sub(r"<!--.*?-->", "", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = escape(text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"`([^`]+)`", r"<font name='Courier' size='8'>\1</font>", text)
    return text.strip()


def build_pdf_from_md(md_path: Path, pdf_path: Path, max_sections: int | None = None, abstract_only: bool = False) -> None:
    pdf_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=LETTER,
        leftMargin=0.72 * inch,
        rightMargin=0.72 * inch,
        topMargin=0.68 * inch,
        bottomMargin=0.68 * inch,
        title=pdf_path.stem,
    )
    styles = getSampleStyleSheet()
    s_title = ParagraphStyle("PaperTitle", parent=styles["Title"], fontSize=14, leading=17, spaceAfter=8)
    s_h1 = ParagraphStyle("H1", parent=styles["Heading1"], fontSize=11.5, leading=14, spaceBefore=10, spaceAfter=4, textColor=colors.HexColor("#103050"))
    s_h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=10, leading=12.5, spaceBefore=7, spaceAfter=3)
    s_body = ParagraphStyle("Body", parent=styles["BodyText"], fontSize=8.8, leading=11.6, spaceAfter=4.5)
    s_note = ParagraphStyle("Note", parent=styles["BodyText"], fontSize=8.0, leading=10.5, backColor=colors.HexColor("#F2F5F8"), borderPadding=5, spaceAfter=6)
    s_cell = ParagraphStyle("Cell", parent=styles["BodyText"], fontSize=6.8, leading=8.4)

    story = []
    lines = md_path.read_text(encoding="utf-8", errors="replace").splitlines()
    table_buf: list[list[str]] = []
    sec_count = 0
    in_abstract = False
    abstract_done = False

    def flush_table() -> None:
        nonlocal table_buf
        if not table_buf:
            return
        rows_rl = []
        for r_i, row in enumerate(table_buf):
            if all(set(c.strip()) <= {"-", ":", " "} for c in row):
                continue
            rows_rl.append([Paragraph(_md_inline_to_rl(c), s_cell) for c in row])
        if rows_rl:
            ncols = max(len(r) for r in rows_rl)
            rows_rl = [r + [Paragraph("", s_cell)] * (ncols - len(r)) for r in rows_rl]
            col_w = (7.06 * inch) / ncols
            t = Table(rows_rl, colWidths=[col_w] * ncols, repeatRows=1)
            t.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#DCE6F1")),
                        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#8899AA")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("TOPPADDING", (0, 0), (-1, -1), 2.5),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
                    ]
                )
            )
            story.append(t)
            story.append(Spacer(1, 5))
        table_buf = []

    for raw in lines:
        s = raw.strip()
        if s.startswith("|"):
            if abstract_only and abstract_done:
                continue
            table_buf.append([c.strip() for c in s.strip("|").split("|")])
            continue
        flush_table()
        if not s or s == "---" or s.startswith("!["):
            continue
        if s.startswith("# "):
            story.append(Paragraph(_md_inline_to_rl(s[2:]), s_title))
            continue
        if s.startswith("## "):
            hdr = s[3:].strip()
            if abstract_only:
                if hdr.lower().startswith("abstract"):
                    in_abstract = True
                elif in_abstract:
                    abstract_done = True
                    break
                else:
                    continue
            sec_count += 1
            if max_sections is not None and sec_count > max_sections:
                break
            story.append(Paragraph(_md_inline_to_rl(hdr), s_h1))
            continue
        if abstract_only and not in_abstract:
            if s.startswith("> "):
                story.append(Paragraph(_md_inline_to_rl(s[2:]), s_note))
            continue
        if s.startswith("### "):
            story.append(Paragraph(_md_inline_to_rl(s[4:]), s_h2))
        elif s.startswith("> "):
            story.append(Paragraph(_md_inline_to_rl(s[2:]), s_note))
        elif s.startswith("- "):
            story.append(Paragraph("• " + _md_inline_to_rl(s[2:]), s_body))
        else:
            story.append(Paragraph(_md_inline_to_rl(s), s_body))
    flush_table()

    if abstract_only:
        story.append(Spacer(1, 8))
        story.append(
            Paragraph(
                "<b>Structured Summary:</b> Background (TLS 1.2/1.3 inline gateway IPS without decryption), "
                "Methods (Track A eBPF/XDP + INT8 AE + G1–G4 drift guard; Track B synopsis classifiers + fusion + THROTTLE + LOAO), "
                "Key Results (see paper/main.pdf and demo/evidence/), "
                "Limitations (emulated gateway, 1 C2 family in Track A, Linux ML testbed PENDING).",
                s_note,
            )
        )
    if not story:
        story.append(Paragraph("Empty document.", s_body))
    _ = PageBreak
    doc.build(story)


def main() -> int:
    md_path = REPO_ROOT / "paper" / "main.md"
    build_pdf_from_md(md_path, REPO_ROOT / "paper" / "main.pdf")
    build_pdf_from_md(md_path, REPO_ROOT / "paper" / "abstract_onepage.pdf", abstract_only=True)
    print(f"[DONE] Built paper/main.pdf ({(REPO_ROOT / 'paper' / 'main.pdf').stat().st_size:,} B) and paper/abstract_onepage.pdf ({(REPO_ROOT / 'paper' / 'abstract_onepage.pdf').stat().st_size:,} B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
