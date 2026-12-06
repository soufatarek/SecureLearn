"""Signed transcript PDF (D36, SRS M04-01/02). fpdf2 with the bundled DejaVu fonts (non-Latin student names).

Only ``cell``/``multi_cell``/``image`` are used. ``write_html`` is never called: names and titles are data, not
markup. The QR code carries ``<FRONTEND_ORIGIN>/verify-transcript#id=<id>&h=<sha256>``; the fragment never
reaches a server or access log.
"""

from __future__ import annotations

import io
import json
import logging
from pathlib import Path

import segno
from django.conf import settings
from fpdf import FPDF
from fpdf.enums import XPos, YPos

from .models import IssuedTranscript

logging.getLogger("fontTools").setLevel(logging.WARNING)  # font subsetting logs a page of INFO per PDF

FONT_DIR = Path(__file__).resolve().parent / "fonts"
FAMILY = "DejaVu"
QR_MM = 30
LINE_MM = 5
COLUMNS = (("Term", 38), ("Code", 24), ("Title", 62), ("Credits", 18), ("Score", 18), ("Result", 20))  # 180 mm


def verification_url(row: IssuedTranscript) -> str:
    return f"{settings.FRONTEND_ORIGIN.rstrip('/')}/verify-transcript#id={row.pk}&h={row.sha256}"


def _chunks(text: str, size: int) -> list[str]:
    return [text[i:i + size] for i in range(0, len(text), size)] or [""]


def render(row: IssuedTranscript) -> bytes:
    """PDF bytes of an issued transcript, built from the signed payload (never from live data)."""
    payload = json.loads(row.payload)
    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.set_margins(15, 15, 15)
    pdf.add_font(FAMILY, "", str(FONT_DIR / "DejaVuSans.ttf"))
    pdf.add_font(FAMILY, "B", str(FONT_DIR / "DejaVuSans-Bold.ttf"))
    pdf.set_title("SecureLearn LMS - Academic Transcript")
    pdf.set_creator("SecureLearn LMS")
    pdf.add_page()

    def line(text: str, size: float = 10, style: str = "", h: float = 6) -> None:
        pdf.set_font(FAMILY, style, size)
        pdf.cell(0, h, text, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    line("SecureLearn LMS - Academic Transcript", size=16, style="B", h=10)
    line(f"Student: {payload['student']['full_name']}", size=11)
    line(f"Student ID: {payload['student']['id']}", size=9)
    line(f"Issued at (UTC): {payload['issued_at']}", size=9)
    line(f"Issuer: {payload['issuer']}", size=9)
    pdf.ln(4)

    pdf.set_font(FAMILY, "B", 9)
    for title, width in COLUMNS:
        pdf.cell(width, 7, title, border=1, new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.ln(7)
    pdf.set_font(FAMILY, "", 9)
    for r in payload["rows"]:
        cells = [str(v) for v in (r["term"], r["course_code"], r["course_title"], r["credits"], r["score"],
                                  "Pass" if r["passed"] else "Fail")]
        # Wrap, never truncate: a reader compares every line with the verifier page (H1).
        lines = max(len(pdf.multi_cell(w, LINE_MM, v, dry_run=True, output="LINES")) for (_, w), v in zip(COLUMNS, cells))
        height = lines * LINE_MM + 1
        if pdf.get_y() + height > pdf.page_break_trigger:
            pdf.add_page()
        x, y = pdf.get_x(), pdf.get_y()
        for (_, width), value in zip(COLUMNS, cells):
            pdf.rect(x, y, width, height)
            pdf.set_xy(x, y + 0.5)
            pdf.multi_cell(width, LINE_MM, value, align="L", new_x=XPos.RIGHT, new_y=YPos.TOP)
            x += width
        pdf.set_xy(pdf.l_margin, y + height)
    pdf.ln(3)
    line(f"Credits passed: {payload['credits_passed']}", style="B")
    line(f"Pass mark: {payload['pass_mark']}")
    pdf.ln(6)

    if pdf.get_y() > 297 - 15 - 70:  # keep the signature block (about 65 mm) on one page
        pdf.add_page()
    line("Signature", size=11, style="B")
    line(f"Transcript ID: {row.pk}", size=8, h=5)
    line("SHA-256:", size=8, h=5)
    for part in _chunks(row.sha256, 64):
        line(part, size=8, h=4.5)
    line(f"Key ID: {row.kid}", size=8, h=5)
    line("Signature (Ed25519, base64url):", size=8, h=5)
    for part in _chunks(row.signature, 64):
        line(part, size=8, h=4.5)
    pdf.ln(2)
    line(f"Verify at {settings.FRONTEND_ORIGIN.rstrip('/')}/verify-transcript", size=8, h=5)
    qr = io.BytesIO()
    segno.make(verification_url(row), error="m").save(qr, kind="png", scale=4, border=2)
    qr.seek(0)
    pdf.image(qr, x=pdf.l_margin, y=pdf.get_y() + 1, w=QR_MM, h=QR_MM)
    # The signed canonical JSON travels inside the PDF, so the exact signed bytes can be re-verified offline.
    pdf.embed_file(bytes=row.payload.encode("utf-8"), basename="transcript.json", mime_type="application/json")
    return bytes(pdf.output())
