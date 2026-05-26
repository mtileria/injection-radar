"""LLM-based detector – placeholder implementation.

This module defines the interface for an LLM-backed prompt-injection detector.
The actual implementation is intentionally left as a stub; integrating a
real LLM requires API credentials and introduces latency and cost that make
it unsuitable for fast pipeline scanning.

To implement a real detector, subclass :class:`LLMDetector` and override
:meth:`_query_llm`.  The recommended approach is:

1. Extract the full text from the PDF page.
2. Send it to an LLM (e.g. GPT-4o, Claude) with a system prompt that
   instructs the model to act as a security auditor and return a structured
   JSON verdict (``{"is_injection": bool, "reason": str}``).
3. Parse the response and create :class:`~injection_radar.detectors.base.Finding`
   objects accordingly.

References
----------
- Riley Goodside's original prompt injection demonstrations (2022).
- Perez & Ribeiro, "Ignore Previous Prompt: Attack Techniques For Language Models",
  arXiv:2211.09527.
- OWASP Top 10 for LLM Applications – LLM01: Prompt Injection.
"""

from __future__ import annotations

from abc import abstractmethod

from injection_radar.detectors.base import BaseDetector, Finding


class LLMDetector(BaseDetector):
    """Abstract base for LLM-powered detectors (not yet implemented).

    Concrete subclasses must implement :meth:`_query_llm`.
    """

    name = "llm-detector"

    def scan(self, filepath: str) -> list[Finding]:
        """Scan *filepath* using an LLM to detect prompt injection.

        .. note::
            This is a placeholder.  The method raises :exc:`NotImplementedError`
            until a concrete subclass provides :meth:`_query_llm`.
        """
        raise NotImplementedError(
            f"{self.__class__.__name__} is a placeholder.  "
            "Implement _query_llm() in a concrete subclass."
        )

    @abstractmethod
    def _query_llm(self, text: str) -> dict:
        """Send *text* to the LLM and return a parsed verdict dict.

        Expected return format::

            {
                "is_injection": bool,
                "confidence": float,   # 0.0 – 1.0
                "reason": str,
            }
        """
