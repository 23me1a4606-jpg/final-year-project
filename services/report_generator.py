import csv
import os
from datetime import datetime, timezone
from fpdf import FPDF


def _sanitize_text(text: str) -> str:
    return str(text).encode("latin-1", "replace").decode("latin-1")


def generate_csv_report(filepath: str, headers: list, rows: list) -> str:
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        writer.writerows(rows)
    return filepath


def generate_pdf_report(filepath: str, title: str, subtitle: str, kpis: list, headers: list, rows: list) -> str:
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Header banner
    pdf.set_fill_color(13, 21, 38)
    pdf.rect(0, 0, 210, 32, "F")
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_xy(12, 8)
    pdf.cell(0, 8, _sanitize_text(title), ln=True)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_x(12)
    pdf.cell(0, 6, _sanitize_text(f"{subtitle} | Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"), ln=True)

    pdf.set_text_color(20, 24, 35)
    pdf.set_y(38)

    # KPI Summary
    if kpis:
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "Executive Summary", ln=True)
        pdf.set_font("Helvetica", "", 10)
        for label, val in kpis:
            pdf.cell(0, 6, _sanitize_text(f"  - {label}: {val}"), ln=True)
        pdf.ln(4)

    # Data Table
    if headers and rows:
        pdf.set_font("Helvetica", "B", 11)
        pdf.cell(0, 8, "Detailed Records", ln=True)
        col_count = len(headers)
        col_width = 186 / max(col_count, 1)

        pdf.set_fill_color(124, 58, 237)
        pdf.set_text_color(255, 255, 255)
        pdf.set_font("Helvetica", "B", 8)
        for h in headers:
            pdf.cell(col_width, 7, _sanitize_text(str(h)[:22]), border=1, fill=True)
        pdf.ln()

        pdf.set_text_color(25, 25, 35)
        pdf.set_font("Helvetica", "", 8)
        for r in rows[:60]:
            for item in r:
                pdf.cell(col_width, 6, _sanitize_text(str(item)[:24]), border=1)
            pdf.ln()

    pdf.output(filepath)
    return filepath
