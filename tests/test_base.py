"""Tests for ScanResult and Finding data classes."""

from __future__ import annotations

from injection_radar.detectors.base import Finding, ScanResult


def test_scan_result_is_safe_when_no_findings():
    result = ScanResult(filepath="dummy.pdf")
    assert result.is_safe is True


def test_scan_result_not_safe_when_findings_present():
    result = ScanResult(filepath="dummy.pdf")
    result.add(Finding(detector="test", description="something bad"))
    assert result.is_safe is False


def test_finding_str_includes_severity_and_description():
    f = Finding(detector="pattern-matcher", description="Injection found", page=2, severity="high")
    s = str(f)
    assert "HIGH" in s
    assert "Injection found" in s
    assert "page 2" in s


def test_finding_str_no_page():
    f = Finding(detector="x", description="desc", page=None)
    s = str(f)
    assert "page" not in s
