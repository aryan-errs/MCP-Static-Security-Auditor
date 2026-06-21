"""Format and emit scan findings as console output, JSON, or SARIF."""
from __future__ import annotations

import json
import sys
from collections import defaultdict

from scanner.models import Finding, Severity

# ---------------------------------------------------------------------------
# Console output
# ---------------------------------------------------------------------------

_SEV_COLOR: dict[str, str] = {
    "critical": "\033[1;31m",   # bold red
    "high":     "\033[31m",     # red
    "medium":   "\033[33m",     # yellow
    "low":      "\033[36m",     # cyan
    "info":     "\033[90m",     # dark grey
}
_RESET = "\033[0m"

_SEV_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]


def _colorize(text: str, severity: str) -> str:
    """Wrap text in ANSI colour codes when stdout is a TTY."""
    if not sys.stdout.isatty():
        return text
    code = _SEV_COLOR.get(severity, "")
    return f"{code}{text}{_RESET}" if code else text


def to_console(findings: list[Finding]) -> None:
    """Print severity-grouped, human-readable findings to stdout."""
    if not findings:
        print("No findings.")
        return

    # Tally per severity for the summary line
    counts: dict[str, int] = defaultdict(int)
    for f in findings:
        counts[f.severity.value] += 1

    summary_parts = [
        f"{counts[s.value]} {s.value}"
        for s in _SEV_ORDER
        if counts[s.value]
    ]
    print(f"\n{len(findings)} finding(s): {', '.join(summary_parts)}\n")

    # Print grouped by severity, alphabetical by tool_name then rule_id
    grouped: dict[Severity, list[Finding]] = defaultdict(list)
    for f in findings:
        grouped[f.severity].append(f)

    for sev in _SEV_ORDER:
        if not grouped[sev]:
            continue
        for f in sorted(grouped[sev], key=lambda x: (x.tool_name, x.rule_id)):
            tag = _colorize(f"[{sev.value.upper()}]", sev.value)
            print(f"{tag} {f.rule_id}  {f.tool_name}")
            print(f"  at:       {f.location}")
            print(f"  message:  {f.message}")
            print(f"  evidence: {f.evidence}")
            print(f"  fix:      {f.remediation}")
            print()


# ---------------------------------------------------------------------------
# JSON output
# ---------------------------------------------------------------------------

def to_json(findings: list[Finding]) -> str:
    """Serialise findings to a JSON string (array of objects)."""
    return json.dumps(
        [
            {
                "rule_id":     f.rule_id,
                "severity":    f.severity.value,
                "tool_name":   f.tool_name,
                "location":    f.location,
                "message":     f.message,
                "evidence":    f.evidence,
                "remediation": f.remediation,
            }
            for f in findings
        ],
        indent=2,
    )


# ---------------------------------------------------------------------------
# SARIF 2.1.0 output
# ---------------------------------------------------------------------------

_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH:     "error",
    Severity.MEDIUM:   "warning",
    Severity.LOW:      "note",
    Severity.INFO:     "none",
}


def to_sarif(findings: list[Finding], tool_version: str = "0.1.0") -> dict:
    """Build a SARIF 2.1.0 document from findings."""
    # Collect unique rules in encounter order
    rules_seen: dict[str, dict] = {}
    for f in findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "shortDescription": {"text": f.message},
                "helpUri": "https://github.com/your-org/mcp-security-scanner",
            }

    results = [
        {
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f.message},
            "locations": [
                {
                    "logicalLocations": [
                        {
                            "name": f.tool_name,
                            "kind": "module",
                            "decoratedName": f.location,
                        }
                    ]
                }
            ],
            "properties": {
                "severity":    f.severity.value,
                "evidence":    f.evidence,
                "remediation": f.remediation,
            },
        }
        for f in findings
    ]

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-security-scanner",
                        "version": tool_version,
                        "informationUri": "https://github.com/your-org/mcp-security-scanner",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
