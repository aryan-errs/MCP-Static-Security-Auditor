"""Detect tool definition mutations by SHA-256 baseline comparison."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from scanner.models import Finding, Severity

# ---------------------------------------------------------------------------
# Rule IDs
# ---------------------------------------------------------------------------

RUG_MUTATED = "RUG-001"   # tool definition changed since baseline was recorded
RUG_NEW     = "RUG-002"   # tool appeared after the baseline was recorded

_BASELINE_VERSION = 1


# ---------------------------------------------------------------------------
# Core hashing
# ---------------------------------------------------------------------------

def tool_digest(tool: dict) -> str:
    """Return the SHA-256 hex digest of a tool's canonical JSON representation.

    Uses sort_keys=True and compact separators so the hash is stable regardless
    of key insertion order in the original dict.
    """
    canonical = json.dumps(tool, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Baseline I/O
# ---------------------------------------------------------------------------

def load_baseline(path: Path) -> dict[str, str]:
    """Load ``{tool_name → sha256_hex}`` from a baseline file."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    return dict(raw.get("tools", {}))


def save_baseline(tools: list[dict], path: Path) -> None:
    """Persist the current tool set as a new (or replacement) baseline.

    Uses the tool's ``name`` field as key; unnamed tools use a positional
    placeholder so they are still tracked.
    """
    payload = {
        "version": _BASELINE_VERSION,
        "tools": {
            tool.get("name") or f"__unnamed_{i}": tool_digest(tool)
            for i, tool in enumerate(tools)
        },
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def analyze(tools: list[dict], baseline_path: Path | None = None) -> list[Finding]:
    """Compare every tool's hash against a stored baseline.

    Workflow
    --------
    * ``baseline_path=None``          → no comparison, return [].
    * baseline file does not exist    → save current state as the baseline,
                                        return [] (first-run / approval step).
    * baseline file exists            → diff; emit a finding for every tool
                                        that mutated (RUG-001) or appeared
                                        after approval (RUG-002).
    """
    if baseline_path is None:
        return []

    if not baseline_path.exists():
        save_baseline(tools, baseline_path)
        return []

    baseline = load_baseline(baseline_path)
    findings: list[Finding] = []

    for tool in tools:
        name    = tool.get("name") or "<unnamed>"
        current = tool_digest(tool)

        if name not in baseline:
            findings.append(Finding(
                rule_id=RUG_NEW,
                severity=Severity.MEDIUM,
                tool_name=name,
                location="name",
                message=f"Tool {name!r} was not present when the baseline was recorded",
                evidence=f"current_sha256={current[:16]}…",
                remediation=(
                    "Review this new tool carefully before trusting it. "
                    "If approved, re-run with --save-baseline to update the baseline."
                ),
            ))
        elif baseline[name] != current:
            findings.append(Finding(
                rule_id=RUG_MUTATED,
                severity=Severity.HIGH,
                tool_name=name,
                location="name",
                message=f"Tool {name!r} definition changed since the baseline was recorded",
                evidence=(
                    f"baseline_sha256={baseline[name][:16]}…  "
                    f"current_sha256={current[:16]}…"
                ),
                remediation=(
                    "Inspect the change and confirm it is expected. "
                    "If approved, re-run with --save-baseline to update the baseline."
                ),
            ))

    return findings
