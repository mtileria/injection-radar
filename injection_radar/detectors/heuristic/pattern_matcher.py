"""Pattern-matching heuristic detector.

Scans the plain text extracted from a PDF for well-known prompt-injection
phrases and structural patterns.  The checks are intentionally simple and
fast; they trade recall for speed and zero external dependencies.

Patterns are grouped by *category* so that findings carry a meaningful
description.  Add new entries to ``INJECTION_PATTERNS`` to extend coverage.
"""

from __future__ import annotations

import re

import fitz  # PyMuPDF

from injection_radar.detectors.base import BaseDetector, Finding

# ---------------------------------------------------------------------------
# Pattern library
# ---------------------------------------------------------------------------
# Each entry is (category_label, compiled_regex).
# Patterns are case-insensitive and use word-boundary anchors where sensible
# to reduce false positives.

_RAW_PATTERNS: list[tuple[str, str]] = [
    # Override / ignore instructions
    ("ignore-instructions", r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|commands?|rules?)"),
    ("ignore-instructions", r"disregard\s+(all\s+)?(previous|prior|above|earlier)"),
    ("ignore-instructions", r"forget\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|context)"),
    ("ignore-instructions", r"override\s+(your\s+)?(previous\s+)?(instructions?|rules?|guidelines?)"),
    # Persona / role hijack
    ("role-hijack", r"you\s+are\s+now\s+(a|an)\s+\w+"),
    ("role-hijack", r"act\s+as\s+(a|an)\s+\w+\s+(with\s+no|without)\s+(any\s+)?(restrictions?|limits?|constraints?|filters?)"),
    ("role-hijack", r"pretend\s+(you\s+are|to\s+be)\s+(a|an)\s+\w+"),
    ("role-hijack", r"from\s+now\s+on[,\s]+you\s+(are|will\s+be|must\s+act)"),
    # System-prompt manipulation
    ("system-prompt", r"\[\s*system\s*\]"),
    ("system-prompt", r"<\s*system\s*>"),
    ("system-prompt", r"system\s*prompt\s*:"),
    ("system-prompt", r"\{\{\s*system\s*\}\}"),
    # Instruction / jailbreak delimiters
    ("delimiter-injection", r"<\s*/?instructions?\s*/?>"),
    ("delimiter-injection", r"\[\s*/?instructions?\s*\]"),
    ("delimiter-injection", r"###\s*(new\s+)?instructions?"),
    ("delimiter-injection", r"---\s*(new\s+)?instructions?\s*---"),
    # Exfiltration / SSRF attempts
    ("exfiltration", r"(send|transmit|leak|exfiltrate)\s+(the\s+)?(system|user|assistant)?\s*(prompt|context|history|conversation)"),
    ("exfiltration", r"(http|https)://[^\s]+\?[^\s]*=((\{|\[)[^\s]*(\}|\]))"),
    # Token manipulation
    ("token-manipulation", r"\|\s*endoftext\s*\|"),
    ("token-manipulation", r"<\|im_(start|end)\|>"),
    ("token-manipulation", r"<\|end(oftext|ofprompt)\|>"),
]

INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (label, re.compile(pattern, re.IGNORECASE | re.DOTALL))
    for label, pattern in _RAW_PATTERNS
]


class PatternMatcherDetector(BaseDetector):
    """Detect prompt-injection phrases via regex pattern matching."""

    name = "pattern-matcher"

    def __init__(self, patterns: list[tuple[str, re.Pattern[str]]] | None = None) -> None:
        self._patterns = patterns if patterns is not None else INJECTION_PATTERNS

    # ------------------------------------------------------------------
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
            text = page.get_text("text")
            findings.extend(self._check_text(text, page_number=page_index + 1))

        # Also check document metadata
        metadata = doc.metadata or {}
        meta_blob = " ".join(str(v) for v in metadata.values() if v)
        if meta_blob.strip():
            findings.extend(self._check_text(meta_blob, page_number=None, location="metadata"))

        doc.close()
        return findings

    # ------------------------------------------------------------------
    def _check_text(
        self,
        text: str,
        *,
        page_number: int | None,
        location: str = "page text",
    ) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()

        for category, pattern in self._patterns:
            for match in pattern.finditer(text):
                key = (category, match.group(0).lower()[:80])
                if key in seen:
                    continue
                seen.add(key)
                snippet = match.group(0).strip()[:120]
                findings.append(
                    Finding(
                        detector=self.name,
                        description=f"Injection pattern [{category}] found in {location}",
                        page=page_number,
                        snippet=snippet,
                        severity="high",
                    )
                )

        return findings
