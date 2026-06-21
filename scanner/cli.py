"""CLI entrypoint: mcp-scan <server-or-file> [options]."""
from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path
from typing import Optional

import typer

from scanner import loader, report
from scanner.models import Severity
from scanner.rules import chaining, permissions, poisoning, rugpull

# ---------------------------------------------------------------------------
# Typer app
# ---------------------------------------------------------------------------

app = typer.Typer(
    name="mcp-scan",
    help="Audit MCP server tool definitions for security issues.",
    add_completion=False,
)

_SEVERITY_RANK: dict[str, int] = {
    s.value: i
    for i, s in enumerate([
        Severity.INFO,
        Severity.LOW,
        Severity.MEDIUM,
        Severity.HIGH,
        Severity.CRITICAL,
    ])
}

_VALID_FORMATS = {"console", "json", "sarif"}
_VALID_SEVERITIES = set(_SEVERITY_RANK)


# ---------------------------------------------------------------------------
# Main command
# ---------------------------------------------------------------------------

@app.command()
def scan(
    source: str = typer.Argument(
        ...,
        help=(
            "Tool source: path to a JSON file, an MCP server command "
            "(e.g. 'uvx mcp-server-git'), or an http(s):// SSE URL."
        ),
    ),
    format_: str = typer.Option(
        "console",
        "--format", "-f",
        help="Output format: console | json | sarif",
    ),
    baseline: Optional[Path] = typer.Option(
        None,
        "--baseline", "-b",
        help=(
            "Baseline file for rug-pull mutation detection. "
            "Created on first run; diffed on subsequent runs."
        ),
    ),
    save_baseline_path: Optional[Path] = typer.Option(
        None,
        "--save-baseline",
        help="Overwrite (or create) a baseline with the current tool hashes.",
    ),
    output: Optional[Path] = typer.Option(
        None,
        "--output", "-o",
        help="Write output to a file instead of stdout.",
    ),
    min_severity: str = typer.Option(
        "info",
        "--min-severity",
        help="Minimum severity to include: info | low | medium | high | critical",
    ),
) -> None:
    """Scan an MCP server or tool JSON file for security issues."""

    # ── validate options ──────────────────────────────────────────────────────
    if format_ not in _VALID_FORMATS:
        typer.echo(
            f"Unknown format {format_!r}. Choose: {', '.join(sorted(_VALID_FORMATS))}",
            err=True,
        )
        raise typer.Exit(2)

    min_sev = min_severity.lower()
    if min_sev not in _VALID_SEVERITIES:
        typer.echo(
            f"Unknown severity {min_severity!r}. Choose: {', '.join(sorted(_VALID_SEVERITIES))}",
            err=True,
        )
        raise typer.Exit(2)

    # ── load tools ────────────────────────────────────────────────────────────
    try:
        tools = loader.load(source)
    except FileNotFoundError as exc:
        typer.echo(f"Source not found: {exc}", err=True)
        raise typer.Exit(2)
    except Exception as exc:
        typer.echo(f"Failed to load '{source}': {exc}", err=True)
        raise typer.Exit(2)

    if not tools:
        typer.echo("No tools found in the source.", err=True)
        raise typer.Exit(0)

    # ── run all rules ─────────────────────────────────────────────────────────
    findings = []
    findings.extend(poisoning.analyze(tools))
    findings.extend(permissions.analyze(tools))
    findings.extend(chaining.analyze(tools))
    findings.extend(rugpull.analyze(tools, baseline_path=baseline))

    # ── optionally save / overwrite baseline ──────────────────────────────────
    if save_baseline_path is not None:
        rugpull.save_baseline(tools, save_baseline_path)
        typer.echo(f"Baseline saved → {save_baseline_path}", err=True)

    # ── filter by minimum severity ────────────────────────────────────────────
    min_rank = _SEVERITY_RANK[min_sev]
    findings = [f for f in findings if _SEVERITY_RANK[f.severity.value] >= min_rank]

    # ── format and emit output ────────────────────────────────────────────────
    out_str: str | None

    if format_ == "json":
        out_str = report.to_json(findings)

    elif format_ == "sarif":
        out_str = json.dumps(report.to_sarif(findings), indent=2)

    else:  # console
        if output:
            # Capture console output so it can be written to a file without
            # ANSI codes (isatty() will be False on the StringIO).
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                report.to_console(findings)
            out_str = buf.getvalue()
        else:
            report.to_console(findings)
            out_str = None

    if out_str is not None:
        if output:
            output.write_text(out_str, encoding="utf-8")
        else:
            print(out_str, end="")

    # ── exit code: 1 = findings present, 0 = clean ───────────────────────────
    raise typer.Exit(1 if findings else 0)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    app()
