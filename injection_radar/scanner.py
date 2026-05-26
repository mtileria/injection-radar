"""PDF scanner – orchestrates all enabled detectors over a PDF file."""

from __future__ import annotations

from injection_radar.detectors.base import BaseDetector, ScanResult
from injection_radar.detectors.heuristic import InvisibleTextDetector, PatternMatcherDetector

# Default detector chain executed for every PDF scan.
DEFAULT_DETECTORS: list[BaseDetector] = [
    PatternMatcherDetector(),
    InvisibleTextDetector(),
]


def scan_pdf(filepath: str, detectors: list[BaseDetector] | None = None) -> ScanResult:
    """Run all *detectors* against *filepath* and return a :class:`ScanResult`.

    Parameters
    ----------
    filepath:
        Absolute or relative path to the PDF file.
    detectors:
        Ordered list of detector instances to run.  Defaults to
        :data:`DEFAULT_DETECTORS` (pattern-matcher + invisible-text).
    """
    if detectors is None:
        detectors = DEFAULT_DETECTORS

    result = ScanResult(filepath=filepath)
    for detector in detectors:
        for finding in detector.scan(filepath):
            result.add(finding)
    return result
