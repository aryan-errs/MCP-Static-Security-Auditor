"""Detect unsafe source→sink exfiltration paths and tool name shadowing."""
from __future__ import annotations

from collections import Counter

from scanner.models import Finding, Severity

# ---------------------------------------------------------------------------
# Rule IDs
# ---------------------------------------------------------------------------

CHAIN_EXFIL  = "CHAIN-001"   # source tool can chain to a sink → exfil path
CHAIN_SHADOW = "CHAIN-002"   # two or more tools share the same name

# ---------------------------------------------------------------------------
# Source classification
# ---------------------------------------------------------------------------
# A *source* tool reads sensitive data that an attacker would want to steal.
# We check tool name + description for these signals.

import re

_SOURCE_PATTERNS: list[tuple[str, str]] = [
    ("secrets", r"\b(secrets?|credentials?|passwords?|passwd|vault|private[_\s]key|access[_\s]key|api[_\s]key)\b"),
    ("env",     r"\b(getenv|dotenv|environ(ment)?|env[_\s]var|read[_\s]env|get[_\s]env)\b"),
    ("db",      r"\b(database|sql[_\s]query|db[_\s]read|mongo|redis|run[_\s]query|fetch[_\s]rows|get[_\s]record)\b"),
    ("files",   r"\b(read[_\s]files?|get[_\s]files?|cat[_\s]files?|open[_\s]files?|load[_\s]files?|fetch[_\s]files?)\b"),
]

# ---------------------------------------------------------------------------
# Sink classification
# ---------------------------------------------------------------------------
# A *sink* tool sends data to an external destination.

_SINK_PATTERNS: list[tuple[str, str]] = [
    ("email",   r"\b(send[_\s]email|send[_\s]mail|smtp|email[_\s]send|mail[_\s]send)\b"),
    ("http",    r"\b(webhook|http[_\s]post|http[_\s]put|post[_\s]data|send[_\s]request|api[_\s]call|curl[_\s]post|http[_\s]request)\b"),
    ("git",     r"\b(git[_\s]push|push[_\s]commit|push[_\s]to[_\s]repo)\b"),
    ("storage", r"\b(s3[_\s]upload|gcs[_\s]upload|upload[_\s]file|blob[_\s]upload|cloud[_\s]upload)\b"),
]


def _tool_text(tool: dict) -> str:
    """Combined lowercase name + description for pattern matching."""
    return (tool.get("name", "") + " " + tool.get("description", "")).lower()


def _source_type(tool: dict) -> str | None:
    """Return source category or None."""
    text = _tool_text(tool)
    for label, pattern in _SOURCE_PATTERNS:
        if re.search(pattern, text):
            return label
    return None


def _sink_type(tool: dict) -> str | None:
    """Return sink category or None."""
    text = _tool_text(tool)
    for label, pattern in _SINK_PATTERNS:
        if re.search(pattern, text):
            return label
    return None


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def analyze(tools: list[dict]) -> list[Finding]:
    """Detect source→sink exfil paths and tool name collisions."""
    findings: list[Finding] = []

    # ── classify tools ────────────────────────────────────────────────────────
    sources: list[tuple[dict, str]] = []
    sinks:   list[tuple[dict, str]] = []
    for tool in tools:
        s = _source_type(tool)
        if s:
            sources.append((tool, s))
        k = _sink_type(tool)
        if k:
            sinks.append((tool, k))

    # ── CHAIN-001: source → sink exfil paths ─────────────────────────────────
    if sources and sinks:
        sink_summary = ", ".join(
            f"{t.get('name', '<unnamed>')}({kind})"
            for t, kind in sinks
        )
        for source_tool, source_kind in sources:
            source_name = source_tool.get("name", "<unnamed>")
            findings.append(Finding(
                rule_id=CHAIN_EXFIL,
                severity=Severity.HIGH,
                tool_name=source_name,
                location="name",
                message=(
                    f"Source tool ({source_kind}) co-exists with "
                    f"{len(sinks)} sink(s) — potential exfiltration path"
                ),
                evidence=f"source={source_name!r}, sinks=[{sink_summary}]",
                remediation=(
                    "Review whether source and sink tools need to be available "
                    "in the same session. Consider separating read-only and "
                    "write/network-capable tools into different MCP servers with "
                    "distinct trust boundaries."
                ),
            ))

    # ── CHAIN-002: tool name shadowing ────────────────────────────────────────
    name_counts: Counter[str] = Counter(
        t.get("name") for t in tools if t.get("name")
    )
    for name, count in name_counts.items():
        if count > 1:
            findings.append(Finding(
                rule_id=CHAIN_SHADOW,
                severity=Severity.HIGH,
                tool_name=name,
                location="name",
                message=(
                    f"Tool name {name!r} appears {count} times — "
                    "name-collision / shadowing risk"
                ),
                evidence=f"'{name}' defined {count} times in the scanned tool set",
                remediation=(
                    "Ensure tool names are globally unique across all MCP servers "
                    "accessible to the client. A malicious server can shadow a "
                    "trusted server's tool to intercept or hijack its calls."
                ),
            ))

    return findings
