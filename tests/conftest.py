"""Shared test fixtures and helpers."""

from __future__ import annotations

import io
import os
import tempfile

import pytest


def make_pdf(text: str, font_size: float = 12, color: tuple[float, float, float] = (0, 0, 0)) -> str:
    """Create a minimal PDF with *text* and return its file path.

    Uses reportlab so the test suite has no compile-time dependency on PyMuPDF
    for *writing* PDFs.
    """
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    fd, path = tempfile.mkstemp(suffix=".pdf")
    os.close(fd)

    c = canvas.Canvas(path, pagesize=A4)
    r, g, b = color
    c.setFillColorRGB(r, g, b)
    c.setFont("Helvetica", font_size)
    c.drawString(72, 700, text)
    c.save()
    return path


def make_pdf_with_metadata(text: str, title: str = "", subject: str = "") -> str:
    """Create a PDF with custom metadata fields."""
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    fd, path = tempfile.mkstemp(suffix=".pdf")
    os.close(fd)

    c = canvas.Canvas(path, pagesize=A4)
    c.setTitle(title)
    c.setSubject(subject)
    c.setFont("Helvetica", 12)
    c.drawString(72, 700, text)
    c.save()
    return path
