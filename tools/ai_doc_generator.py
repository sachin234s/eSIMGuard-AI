"""Incremental Developer Doc Generator for eSIMGuard AI Nuances (Markdown + PDF).

Usage:
    # List recorded nuances
    backend/.venv/bin/python tools/ai_doc_generator.py list

    # Incrementally record a new nuance
    backend/.venv/bin/python tools/ai_doc_generator.py add \
        --id NUANCE-07 \
        --title "Token Grounding" \
        --category "Prompting" \
        --java-analogy "Like DTO validation against DB rows" \
        --core-concept "Instruct the model to cite only observed IDs." \
        --where-used "backend/app/ai_analyzer.py" \
        --code-snippet "Cite ONLY observed PE IDs..." \
        --pitfall "Hallucinated rule names -> Fix: strict citation instructions."

    # Generate docs/eSIMGuard_AI_Nuances_Guide.md and docs/eSIMGuard_AI_Nuances_Guide.pdf
    backend/.venv/bin/python tools/ai_doc_generator.py build
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
from pathlib import Path
from typing import Any

from fpdf import FPDF

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_FILE = ROOT_DIR / "docs" / "ai_nuances.json"
OUT_MD = ROOT_DIR / "docs" / "eSIMGuard_AI_Nuances_Guide.md"
OUT_PDF = ROOT_DIR / "docs" / "eSIMGuard_AI_Nuances_Guide.pdf"


def _ascii_safe(text: str) -> str:
    """Normalize common Unicode punctuation to latin-1 safe ASCII for built-in PDF fonts."""
    replacements = {
        "\u2014": "--",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2192": "->",
        "\u2194": "<->",
        "\u2265": ">=",
        "\u2264": "<=",
        "\u2022": "*",
        "\u00b7": "|",
    }
    for src, dst in replacements.items():
        text = text.replace(src, dst)
    return text.encode("latin-1", errors="replace").decode("latin-1")


def load_store() -> dict[str, Any]:
    if not DATA_FILE.exists():
        return {
            "project": "eSIMGuard",
            "track": "BUILD 2036 - Track 03: Digital Infrastructure",
            "target_audience": "Java / Telecom Engineers Learning Production AI",
            "last_updated": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "nuances": [],
        }
    return json.loads(DATA_FILE.read_text(encoding="utf-8"))


def save_store(store: dict[str, Any]) -> None:
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    store["last_updated"] = dt.datetime.now().astimezone().isoformat(timespec="seconds")
    DATA_FILE.write_text(json.dumps(store, indent=2) + "\n", encoding="utf-8")


def add_nuance(args: argparse.Namespace) -> None:
    store = load_store()
    nuances: list[dict[str, Any]] = store.get("nuances", [])
    nuance_id = args.id or f"NUANCE-{len(nuances) + 1:02d}"
    entry = {
        "id": nuance_id,
        "title": args.title,
        "category": args.category,
        "java_analogy": args.java_analogy,
        "core_concept": args.core_concept,
        "where_used": args.where_used,
        "code_snippet": args.code_snippet,
        "pitfall_and_fix": args.pitfall,
        "added_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    existing_idx = next((i for i, n in enumerate(nuances) if n["id"] == nuance_id), None)
    if existing_idx is not None:
        nuances[existing_idx] = entry
        print(f"Updated existing nuance {nuance_id}: {args.title}")
    else:
        nuances.append(entry)
        print(f"Added nuance {nuance_id}: {args.title}")
    store["nuances"] = nuances
    save_store(store)


def build_markdown(store: dict[str, Any]) -> Path:
    lines = [
        f"# {store['project']} — Developer AI Nuances Study Guide",
        "",
        f"> **Track:** {store['track']}  ",
        f"> **Audience:** {store['target_audience']}  ",
        f"> **Last Updated:** {store['last_updated']}  ",
        f"> **Total Concepts Recorded:** {len(store.get('nuances', []))}",
        "",
        "---",
        "",
    ]
    for item in store.get("nuances", []):
        lines.extend(
            [
                f"## {item['id']}: {item['title']}",
                f"**Category:** `{item['category']}`  ",
                f"**Where Used:** `{item['where_used']}`",
                "",
                f"- **Java Developer Analogy:** {item['java_analogy']}",
                f"- **Core AI Concept:** {item['core_concept']}",
                f"- **Pitfall & Production Fix:** {item['pitfall_and_fix']}",
                "",
                "```python",
                item["code_snippet"],
                "```",
                "",
                "---",
                "",
            ]
        )
    OUT_MD.write_text("\n".join(lines), encoding="utf-8")
    return OUT_MD


class NuancePdf(FPDF):
    """Styled FPDF2 document renderer for eSIMGuard developer AI study guide."""

    def header(self) -> None:
        if self.page_no() == 1:
            return
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(100, 116, 139)
        self.cell(0, 8, "eSIMGuard Developer AI Nuances Guide | BUILD 2036 Track 03", align="L")
        self.ln(6)
        self.set_draw_color(203, 213, 225)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(4)

    def footer(self) -> None:
        self.set_y(-14)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(148, 163, 184)
        self.cell(0, 8, f"Page {self.page_no()}", align="C")


def build_pdf(store: dict[str, Any]) -> Path:
    pdf = NuancePdf()
    pdf.set_auto_page_break(auto=True, margin=16)
    pdf.add_page()

    # Cover Header Banner
    pdf.set_fill_color(15, 23, 42)  # Slate 900
    pdf.rect(10, 10, 190, 38, style="F")
    pdf.set_xy(16, 15)
    pdf.set_font("Helvetica", "B", 18)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(0, 9, _ascii_safe(f"{store['project']} - Developer AI Nuances Guide"))
    pdf.ln(9)
    pdf.set_x(16)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(103, 232, 249)  # Cyan 300
    pdf.cell(0, 6, _ascii_safe(store["track"]))
    pdf.ln(6)
    pdf.set_x(16)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(203, 213, 225)
    pdf.cell(
        0,
        6,
        _ascii_safe(
            f"Recorded Concepts: {len(store.get('nuances', []))} | Updated: {store['last_updated']}"
        ),
    )
    pdf.set_y(54)

    # Quick Index Table
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 8, "Index of Recorded AI Nuances")
    pdf.ln(8)
    for item in store.get("nuances", []):
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(14, 116, 144)
        pdf.cell(26, 6, _ascii_safe(item["id"]))
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(30, 41, 59)
        short_title = item["title"] if len(item["title"]) <= 58 else item["title"][:55] + "..."
        pdf.cell(116, 6, _ascii_safe(short_title))
        pdf.set_font("Helvetica", "I", 8)
        pdf.set_text_color(100, 116, 139)
        pdf.cell(0, 6, _ascii_safe(f"[{item['category']}]"))
        pdf.ln(6)

    pdf.ln(4)

    # Detailed Cards
    for item in store.get("nuances", []):
        if pdf.get_y() > 215:
            pdf.add_page()

        # Section Title Bar
        pdf.set_fill_color(241, 245, 249)
        pdf.set_draw_color(14, 165, 233)
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(
            0,
            8,
            _ascii_safe(f"  {item['id']}: {item['title']}  [{item['category']}]"),
            border="L",
            fill=True,
        )
        pdf.ln(9)

        # Where used
        pdf.set_font("Helvetica", "B", 8)
        pdf.set_text_color(71, 85, 105)
        pdf.cell(22, 5, "Where used:")
        pdf.set_font("Courier", "", 8)
        pdf.set_text_color(14, 116, 144)
        pdf.multi_cell(0, 5, _ascii_safe(item["where_used"]), align="L")
        pdf.ln(1)

        # Java Analogy Box
        pdf.set_fill_color(239, 246, 255)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(30, 64, 175)
        pdf.multi_cell(
            0,
            5,
            _ascii_safe(f"Java Analogy: {item['java_analogy']}"),
            fill=True,
            align="L",
        )
        pdf.ln(2)

        # Core Concept
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(0, 5, "Core Concept:")
        pdf.ln(5)
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(51, 65, 85)
        pdf.multi_cell(0, 5, _ascii_safe(item["core_concept"]), align="L")
        pdf.ln(2)

        # Code Snippet
        pdf.set_fill_color(15, 23, 42)
        pdf.set_text_color(226, 232, 240)
        pdf.set_font("Courier", "", 8)
        pdf.multi_cell(0, 4.5, _ascii_safe(item["code_snippet"]), fill=True, align="L")
        pdf.ln(2)

        # Pitfall & Fix
        pdf.set_fill_color(255, 241, 242)
        pdf.set_text_color(159, 18, 57)
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(0, 5, _ascii_safe(item["pitfall_and_fix"]), fill=True, align="L")
        pdf.ln(6)

    pdf.output(str(OUT_PDF))
    return OUT_PDF


def main() -> None:
    parser = argparse.ArgumentParser(description="Incremental AI Nuances Doc & PDF Generator")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="List all recorded AI nuances")
    sub.add_parser("build", help="Generate Markdown and PDF documentation")

    add_p = sub.add_parser("add", help="Add or update an AI nuance")
    add_p.add_argument("--id", default="", help="Optional ID, e.g. NUANCE-07")
    add_p.add_argument("--title", required=True)
    add_p.add_argument("--category", required=True)
    add_p.add_argument("--java-analogy", required=True)
    add_p.add_argument("--core-concept", required=True)
    add_p.add_argument("--where-used", required=True)
    add_p.add_argument("--code-snippet", required=True)
    add_p.add_argument("--pitfall", required=True)

    args = parser.parse_args()
    if args.command == "list":
        store = load_store()
        for n in store.get("nuances", []):
            print(f"{n['id']} [{n['category']}]: {n['title']}")
    elif args.command == "add":
        add_nuance(args)
    elif args.command == "build":
        store = load_store()
        md_path = build_markdown(store)
        pdf_path = build_pdf(store)
        print(f"Generated Markdown: {md_path}")
        print(f"Generated PDF:      {pdf_path}")


if __name__ == "__main__":
    main()
