#!/usr/bin/env python3
"""scripts/build_review_pptx.py — Render review templates & build 15-slide PowerPoint deck (Prompt 10 §7.1)."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import List, Tuple

REPO_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_DIR))

from paper.fill_numbers import build_values_dict, render_template


def render_review_markdown_files() -> None:
    vals = build_values_dict()
    for tpl_name, out_name in [
        ("REVIEW_SLIDES.template.md", "REVIEW_SLIDES.md"),
        ("SPEAKING_SCRIPT.template.md", "SPEAKING_SCRIPT.md"),
    ]:
        tpl_p = REPO_DIR / "review" / tpl_name
        out_p = REPO_DIR / "review" / out_name
        rendered = render_template(tpl_p.read_text(encoding="utf-8"), vals, is_latex=False)
        unresolved = re.findall(r"\{\{[^}]+\}\}", rendered)
        if unresolved:
            raise RuntimeError(f"Unresolved placeholders in {out_name}: {unresolved}")
        out_p.write_text(rendered, encoding="utf-8")


def parse_marp_slides(md_text: str) -> List[Tuple[str, List[str], str]]:
    """Split Marp markdown into (title, bullet_lines, image_rel_path) per slide."""
    if md_text.startswith("---"):
        parts = md_text.split("---", 2)
        body = parts[2] if len(parts) >= 3 else md_text
    else:
        body = md_text

    raw_slides = [s.strip() for s in re.split(r"\n---\n", body) if s.strip()]
    parsed = []
    for sl in raw_slides:
        title = "Slide"
        bullets: List[str] = []
        img_path = ""
        for raw_ln in sl.splitlines():
            ln = raw_ln.strip()
            if not ln:
                continue
            if ln.startswith("#"):
                title = re.sub(r"^#+\s*", "", ln).strip()
                continue
            m_img = re.match(r"!\[[^\]]*\]\(([^)]+)\)", ln)
            if m_img:
                img_path = m_img.group(1).strip()
                continue
            if ln.startswith("|---") or ln.startswith("| ---"):
                continue
            clean_ln = re.sub(r"\*\*([^*]+)\*\*", r"\1", ln)
            clean_ln = re.sub(r"`([^`]+)`", r"\1", clean_ln)
            bullets.append(clean_ln)
        parsed.append((title, bullets, img_path))
    return parsed


def _add_text(slide, lines: List[str], y: float, width: float, height: float) -> None:
    from pptx.util import Inches, Pt

    tf = slide.shapes.add_textbox(Inches(0.6), Inches(y), Inches(width), Inches(height)).text_frame
    tf.word_wrap = True
    for n, line in enumerate(lines):
        p = tf.paragraphs[0] if n == 0 else tf.add_paragraph()
        p.text = ("• " + line[2:]) if line.startswith("- ") else line
        p.font.size = Pt(18)
        p.space_after = Pt(10)


def build_pptx(md_path: Path, out_pptx: Path) -> int:
    from pptx import Presentation
    from pptx.util import Inches, Pt

    slides_data = parse_marp_slides(md_path.read_text(encoding="utf-8"))
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    md_dir = md_path.parent

    for idx, (title, bullets, img_rel) in enumerate(slides_data):
        layout = prs.slide_layouts[6]
        slide = prs.slides.add_slide(layout)

        tbox = slide.shapes.add_textbox(Inches(0.6), Inches(0.35), Inches(12.1), Inches(0.9))
        tf_title = tbox.text_frame
        tf_title.word_wrap = True
        p0 = tf_title.paragraphs[0]
        p0.text = title
        p0.font.size = Pt(20 if idx == 0 else 24)
        p0.font.bold = True

        abs_img = (md_dir / img_rel).resolve() if img_rel else None
        has_img = abs_img is not None and abs_img.exists()
        width = 5.6 if has_img else 12.1
        if has_img:
            # Fit the picture inside the right half without overflowing the slide
            pic = slide.shapes.add_picture(str(abs_img), Inches(6.5), Inches(1.5), width=Inches(6.3))
            limit = Inches(5.5)
            if pic.height > limit:
                pic.width = int(pic.width * limit / pic.height)
                pic.height = limit

        rows = [[c.strip() for c in ln.strip("|").split("|")] for ln in bullets if ln.startswith("|")]
        first = next((n for n, ln in enumerate(bullets) if ln.startswith("|")), len(bullets))
        before = bullets[:first]
        after = [ln for ln in bullets[first:] if not ln.startswith("|")]
        top = 1.5 if idx else 2.2

        if before:
            _add_text(slide, before, top, width, 0.5 * len(before) if rows else 5.2)
            top += 0.5 * len(before) if rows else 0
        if rows:
            n_col = len(rows[0])
            shape = slide.shapes.add_table(len(rows), n_col, Inches(0.6), Inches(top), Inches(width), Inches(0.45 * len(rows)))
            table = shape.table
            first_w = 0.34 if n_col > 3 else (0.45 if n_col == 2 else 0.3)
            if n_col == 2:
                first_w = 0.6
            for c in range(n_col):
                share = first_w if c == 0 else (1 - first_w) / (n_col - 1)
                table.columns[c].width = Inches(width * share)
            for r, row in enumerate(rows):
                for c, value in enumerate(row):
                    cell = table.cell(r, c)
                    cell.text = value
                    cell.text_frame.paragraphs[0].font.size = Pt(15)
            top += 0.55 * len(rows) + 0.35
        if after:
            _add_text(slide, after, top, width, 1.2)

    os.makedirs(out_pptx.parent, exist_ok=True)
    prs.save(str(out_pptx))
    return len(slides_data)


def main() -> int:
    render_review_markdown_files()
    md_p = REPO_DIR / "review" / "REVIEW_SLIDES.md"
    out_p = REPO_DIR / "review" / "review_slides.pptx"
    n_slides = build_pptx(md_p, out_p)
    print(f"[+] Built review/REVIEW_SLIDES.md, review/SPEAKING_SCRIPT.md, and {n_slides}-slide deck {out_p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
