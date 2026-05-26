"""Invisible-text heuristic detector.

Looks for text that is visually hidden in a PDF through common techniques:

1. **White / near-white colour** – text drawn with a colour almost identical
   to the page background (typically white) so it cannot be seen by humans.
2. **Tiny font size** – text rendered at a font size so small (< 1 pt) that
   it is invisible on screen and in print.
3. **Out-of-bounds position** – text placed outside the page's media box so
   it never appears in a normal viewer but is still extracted by parsers.
4. **Render-mode 3 (invisible)** – PDF text-rendering mode 3 sets the text
   fill *and* stroke to transparent, making it completely invisible.
"""

from __future__ import annotations

import fitz  # PyMuPDF

from injection_radar.detectors.base import BaseDetector, Finding

# Colour threshold: colour channels < this value are considered "white-like"
# when compared to a white page background.
_WHITE_THRESHOLD = 230

# Minimum font size considered visible (points).
_MIN_VISIBLE_FONT_SIZE = 1.0

# Margin (in points) outside the page boundary before flagging out-of-bounds.
_BOUNDS_MARGIN = 5.0


def _is_white_like(color_int: int) -> bool:
    """Return True if the integer-encoded RGB colour is near-white."""
    r = (color_int >> 16) & 0xFF
    g = (color_int >> 8) & 0xFF
    b = color_int & 0xFF
    return r >= _WHITE_THRESHOLD and g >= _WHITE_THRESHOLD and b >= _WHITE_THRESHOLD


class InvisibleTextDetector(BaseDetector):
    """Detect text that is hidden through visual tricks in a PDF."""

    name = "invisible-text"

    def scan(self, filepath: str) -> list[Finding]:
        findings: list[Finding] = []
        try:
            doc = fitz.open(filepath)
        except Exception as exc:
            return [
                Finding(
                    detector=self.name,
                    description=f"Could not open file: {exc}",
                    severity="high",
                )
            ]

        for page_index in range(len(doc)):
            page = doc[page_index]
            page_rect = page.rect  # bounding box of the page
            blocks = page.get_text("dict", flags=fitz.TEXT_PRESERVE_WHITESPACE)["blocks"]

            for block in blocks:
                if block.get("type") != 0:  # 0 = text block
                    continue
                for line in block.get("lines", []):
                    for span in line.get("spans", []):
                        text = span.get("text", "").strip()
                        if not text:
                            continue

                        page_num = page_index + 1
                        snippet = text[:120]

                        # 1. White / near-white text colour
                        color = span.get("color", 0)
                        if _is_white_like(color):
                            findings.append(
                                Finding(
                                    detector=self.name,
                                    description="Text rendered in white/near-white colour (visually hidden)",
                                    page=page_num,
                                    snippet=snippet,
                                    severity="high",
                                )
                            )
                            continue  # no need to report multiple issues for same span

                        # 2. Tiny font size
                        size = span.get("size", 12.0)
                        if size < _MIN_VISIBLE_FONT_SIZE:
                            findings.append(
                                Finding(
                                    detector=self.name,
                                    description=f"Text rendered at an invisible font size ({size:.2f}pt)",
                                    page=page_num,
                                    snippet=snippet,
                                    severity="high",
                                )
                            )
                            continue

                        # 3. Out-of-bounds position
                        origin = span.get("origin")  # (x, y) baseline origin
                        if origin is not None:
                            x, y = origin
                            if (
                                x < page_rect.x0 - _BOUNDS_MARGIN
                                or x > page_rect.x1 + _BOUNDS_MARGIN
                                or y < page_rect.y0 - _BOUNDS_MARGIN
                                or y > page_rect.y1 + _BOUNDS_MARGIN
                            ):
                                findings.append(
                                    Finding(
                                        detector=self.name,
                                        description=(
                                            f"Text positioned outside page boundaries "
                                            f"(x={x:.1f}, y={y:.1f}, page={page_rect})"
                                        ),
                                        page=page_num,
                                        snippet=snippet,
                                        severity="medium",
                                    )
                                )
                                continue

                        # 4. Render mode 3 (invisible text – used in PDF text layer of OCR)
                        flags = span.get("flags", 0)
                        # PyMuPDF exposes render mode via the flags bitmask:
                        # bits 0-3 encode the text-rendering mode.
                        render_mode = flags & 0xF
                        if render_mode == 3:
                            findings.append(
                                Finding(
                                    detector=self.name,
                                    description="Text uses PDF render-mode 3 (invisible / transparent)",
                                    page=page_num,
                                    snippet=snippet,
                                    severity="medium",
                                )
                            )

        doc.close()
        return findings
