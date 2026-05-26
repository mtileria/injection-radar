"""CLI entry point for injection-radar.

Usage examples
--------------

Scan a single PDF::

    injection-radar scan document.pdf

Scan multiple PDFs and print only the safe ones (pipeline mode)::

    injection-radar scan *.pdf --pipeline

Increase verbosity to see all findings::

    injection-radar scan document.pdf -v

Exit codes
----------
0   All scanned files are safe.
1   One or more files contain findings (possible injection).
2   Usage / invocation error.
"""

from __future__ import annotations

import sys

import click

from injection_radar.scanner import scan_pdf


@click.group()
@click.version_option(package_name="injection-radar")
def main() -> None:
    """injection-radar – detect prompt injections in files."""


@main.command()
@click.argument("files", nargs=-1, required=True, type=click.Path(exists=True))
@click.option(
    "--pipeline",
    is_flag=True,
    default=False,
    help="Pipeline mode: print only safe file paths to stdout (one per line).",
)
@click.option(
    "-v",
    "--verbose",
    is_flag=True,
    default=False,
    help="Print all findings even for safe files.",
)
@click.option(
    "--fail-fast",
    is_flag=True,
    default=False,
    help="Stop after the first file that contains findings.",
)
def scan(
    files: tuple[str, ...],
    pipeline: bool,
    verbose: bool,
    fail_fast: bool,
) -> None:
    """Scan one or more PDF FILES for prompt-injection attempts.

    Exits with code 0 when every file is clean, or 1 when any finding is
    detected.
    """
    found_issues = False

    for filepath in files:
        result = scan_pdf(filepath)

        if result.is_safe:
            if pipeline:
                click.echo(filepath)
            else:
                _info(f"✓ SAFE   {filepath}")
        else:
            found_issues = True
            _warn(f"✗ UNSAFE {filepath}  ({len(result.findings)} finding(s))")
            for finding in result.findings:
                _warn(f"  {finding}")
            if fail_fast:
                sys.exit(1)

    sys.exit(1 if found_issues else 0)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _info(msg: str) -> None:
    click.echo(msg, err=False)


def _warn(msg: str) -> None:
    click.echo(msg, err=True)
