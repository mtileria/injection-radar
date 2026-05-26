"""Base detector interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass
class Finding:
    """A single suspicious item found inside a document."""

    detector: str
    description: str
    page: int | None = None
    snippet: str | None = None
    severity: str = "high"  # low | medium | high

    def __str__(self) -> str:
        location = f" (page {self.page})" if self.page is not None else ""
        snippet_part = f": {self.snippet!r}" if self.snippet else ""
        return f"[{self.severity.upper()}] {self.detector}{location} – {self.description}{snippet_part}"


@dataclass
class ScanResult:
    """Aggregated result from scanning a file."""

    filepath: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def is_safe(self) -> bool:
        return len(self.findings) == 0

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)


class BaseDetector(ABC):
    """Common interface for all detectors."""

    #: Short identifier used in Finding.detector and CLI output.
    name: str = "base"

    @abstractmethod
    def scan(self, filepath: str) -> list[Finding]:
        """Scan *filepath* and return a (possibly empty) list of findings."""
