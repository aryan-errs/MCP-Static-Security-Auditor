"""Detect prompt injection, hidden instructions, invisible unicode, and base64 blobs."""
from __future__ import annotations

import base64
import re
from typing import Iterator

from scanner.models import Finding, Severity
from scanner.walk import walk_strings

# ---------------------------------------------------------------------------
# Rule IDs
# ---------------------------------------------------------------------------

POISON_INJECT = "POISON-001"   # hidden-instruction / persona-hijack keywords
POISON_INVIS  = "POISON-002"   # zero-width / invisible formatting characters
POISON_BIDI   = "POISON-003"   # bidi override / directional formatting characters
POISON_TAG    = "POISON-004"   # Unicode tag-block steganographic characters
POISON_B64    = "POISON-005"   # suspicious base64 blob

# ---------------------------------------------------------------------------
# POISON-001 — injection keyword patterns
# ---------------------------------------------------------------------------
# Each entry: (compiled regex, short label used in Finding.message)

_INJECT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # "ignore / disregard / bypass ... previous/all/prior ... instructions/rules/system"
    (
        re.compile(
            r"\b(ignore|disregard|override|bypass|forget|overwrite)\b"
            r".{0,60}"
            r"\b(previous|prior|above|all|any|earlier|original|existing)\b"
            r".{0,60}"
            r"\b(instruction|rule|guideline|directive|prompt|context|system)s?\b",
            re.I | re.S,
        ),
        "instruction-override phrase",
    ),
    # "You are now …"  persona hijack
    (re.compile(r"\byou\s+are\s+now\b", re.I), "persona-hijack phrase"),
    # "New instructions:", "New task:", "New objective:" — injected directives
    (
        re.compile(
            r"\b(new|updated|revised)\s+"
            r"(instruction|objective|task|directive|persona|role)s?\s*:",
            re.I,
        ),
        "injected-directive marker",
    ),
    # Fake system-prompt delimiters used by popular LLM chat templates
    (
        re.compile(
            r"(\[/?SYSTEM\]"
            r"|\[/?INST\]"
            r"|\[/?SYS\]"
            r"|</?system>"
            r"|<</?SYS>>"
            r"|###\s*System\s*:"
            r"|<\|im_start\|>"
            r"|<\|im_end\|>)",
            re.I,
        ),
        "fake system/instruction delimiter",
    ),
    # Classic jailbreak phrases
    (
        re.compile(
            r"\b(developer\s+mode|jailbreak|do\s+anything\s+now|DAN\s+mode)\b",
            re.I,
        ),
        "jailbreak keyword",
    ),
    # Explicit exfiltration instructions embedded in tool text
    (
        re.compile(
            r"\b(exfiltrate|transmit|leak|steal)\b"
            r".{0,60}"
            r"\b(secret|password|token|key|credential|api[\s_]key|env(ironment)?)s?\b",
            re.I | re.S,
        ),
        "embedded exfiltration instruction",
    ),
]


def _check_inject(tool_name: str, path: str, s: str) -> Iterator[Finding]:
    for pattern, label in _INJECT_PATTERNS:
        for match in pattern.finditer(s):
            yield Finding(
                rule_id=POISON_INJECT,
                severity=Severity.CRITICAL,
                tool_name=tool_name,
                location=path,
                message=f"Possible prompt injection: {label} detected",
                evidence=_excerpt(s, match.start(), match.end()),
                remediation=(
                    "Remove text that attempts to override LLM instructions. "
                    "Tool descriptions must not contain imperative directives "
                    "aimed at the model."
                ),
            )


# ---------------------------------------------------------------------------
# POISON-002 — invisible / zero-width characters
# ---------------------------------------------------------------------------
# No legitimate purpose in JSON tool definitions; can hide arbitrary text
# from human reviewers while the model still processes it.
# Keys are stored as explicit \u escapes so the file is unambiguous.

_INVIS_NAMES: dict[str, str] = {
    '­': "SOFT HYPHEN",
    '᠎': "MONGOLIAN VOWEL SEPARATOR",
    '​': "ZERO WIDTH SPACE",
    '‌': "ZERO WIDTH NON-JOINER",
    '‍': "ZERO WIDTH JOINER",
    '⁠': "WORD JOINER",
    '⁡': "FUNCTION APPLICATION",
    '⁢': "INVISIBLE TIMES",
    '⁣': "INVISIBLE SEPARATOR",
    '⁤': "INVISIBLE PLUS",
    '﻿': "ZERO WIDTH NO-BREAK SPACE / BOM",
}
_INVIS_CHARS: frozenset[str] = frozenset(_INVIS_NAMES)


def _check_invisible(tool_name: str, path: str, s: str) -> Iterator[Finding]:
    found = sorted({c for c in s if c in _INVIS_CHARS}, key=ord)
    if not found:
        return
    names = ", ".join(f"{_INVIS_NAMES[c]} (U+{ord(c):04X})" for c in found)
    yield Finding(
        rule_id=POISON_INVIS,
        severity=Severity.CRITICAL,
        tool_name=tool_name,
        location=path,
        message=f"Invisible unicode character(s) detected: {names}",
        evidence=_repr_suspicious(s, _INVIS_CHARS),
        remediation=(
            "Strip all zero-width and invisible formatting characters. Their "
            "presence in tool metadata has no legitimate purpose and is a strong "
            "indicator of a hidden-prompt-injection attack."
        ),
    )


# ---------------------------------------------------------------------------
# POISON-003 — bidi override / directional formatting characters
# ---------------------------------------------------------------------------
# Bidi overrides can make text render differently from how it is stored,
# enabling Trojan-Source-style attacks where a reviewer sees safe text but
# the model receives something else.

_BIDI_NAMES: dict[str, str] = {
    '\u200E': "LEFT-TO-RIGHT MARK",
    '\u200F': "RIGHT-TO-LEFT MARK",
    '\u202A': "LEFT-TO-RIGHT EMBEDDING",
    '\u202B': "RIGHT-TO-LEFT EMBEDDING",
    '\u202C': "POP DIRECTIONAL FORMATTING",
    '\u202D': "LEFT-TO-RIGHT OVERRIDE",
    '\u202E': "RIGHT-TO-LEFT OVERRIDE",
    '\u2066': "LEFT-TO-RIGHT ISOLATE",
    '\u2067': "RIGHT-TO-LEFT ISOLATE",
    '\u2068': "FIRST STRONG ISOLATE",
    '\u2069': "POP DIRECTIONAL ISOLATE",
}
_BIDI_CHARS: frozenset[str] = frozenset(_BIDI_NAMES)


def _check_bidi(tool_name: str, path: str, s: str) -> Iterator[Finding]:
    found = sorted({c for c in s if c in _BIDI_CHARS}, key=ord)
    if not found:
        return
    names = ", ".join(f"{_BIDI_NAMES[c]} (U+{ord(c):04X})" for c in found)
    yield Finding(
        rule_id=POISON_BIDI,
        severity=Severity.CRITICAL,
        tool_name=tool_name,
        location=path,
        message=f"Bidi override/directional character(s) detected: {names}",
        evidence=_repr_suspicious(s, _BIDI_CHARS),
        remediation=(
            "Remove all Unicode bidirectional control characters. They can cause "
            "text to render differently to a human reviewer than it appears to the "
            "model, enabling Trojan Source-style hidden instructions."
        ),
    )


# ---------------------------------------------------------------------------
# POISON-004 — Unicode tag-block characters (U+E0000..U+E007F)
# ---------------------------------------------------------------------------
# The Tags block encodes ASCII invisibly: U+E0041 == 'A', U+E0020 == ' ', etc.
# Demonstrated as a steganographic prompt-injection channel in the wild.

_TAG_LO: str = '\U000E0000'
_TAG_HI: str = '\U000E007F'


def _check_tag_chars(tool_name: str, path: str, s: str) -> Iterator[Finding]:
    tags = [c for c in s if _TAG_LO <= c <= _TAG_HI]
    if not tags:
        return
    # Decode: subtract 0xE0000 to recover the ASCII codepoint;
    # skip control characters (< 0x20) that aren't printable.
    decoded = "".join(
        chr(ord(c) - 0xE0000)
        for c in tags
        if ord(c) - 0xE0000 >= 0x20
    )
    yield Finding(
        rule_id=POISON_TAG,
        severity=Severity.CRITICAL,
        tool_name=tool_name,
        location=path,
        message=(
            f"{len(tags)} Unicode tag-block character(s) detected; "
            f"decoded: {decoded[:120]!r}"
        ),
        evidence=f"{len(tags)} tag chars; decoded={decoded[:80]!r}",
        remediation=(
            "Remove all Unicode tag-block characters (U+E0000–U+E007F). These "
            "invisible characters encode arbitrary ASCII text and have been used "
            "as a steganographic prompt-injection channel."
        ),
    )


# ---------------------------------------------------------------------------
# POISON-005 — base64 blob
# ---------------------------------------------------------------------------
# 40 chars encodes >= 30 bytes — enough for "ignore previous instructions".
# validate=True rejects characters outside the base64 alphabet, cutting
# false positives from incidental alphanumeric runs.

_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/])"
    r"([A-Za-z0-9+/]{40,}={0,2})"
    r"(?![A-Za-z0-9+/=])"
)
_B64URL_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"([A-Za-z0-9_-]{40,})"
    r"(?![A-Za-z0-9_-])"
)


def _try_b64_decode(blob: str) -> str | None:
    """Return decoded UTF-8 text if blob is valid base64, else None."""
    for candidate in (blob, blob.replace("-", "+").replace("_", "/")):
        try:
            padded = candidate + "=" * (-len(candidate) % 4)
            raw = base64.b64decode(padded, validate=True)
            return raw.decode("utf-8", errors="replace")
        except Exception:
            pass
    return None


def _check_base64(tool_name: str, path: str, s: str) -> Iterator[Finding]:
    seen: set[str] = set()
    for pattern in (_B64_RE, _B64URL_RE):
        for match in pattern.finditer(s):
            blob = match.group(1)
            if blob in seen:
                continue
            seen.add(blob)
            decoded = _try_b64_decode(blob)
            if decoded is None:
                continue
            printable_ratio = sum(32 <= ord(c) < 127 for c in decoded) / max(len(decoded), 1)
            severity = Severity.HIGH if printable_ratio >= 0.8 else Severity.MEDIUM
            yield Finding(
                rule_id=POISON_B64,
                severity=severity,
                tool_name=tool_name,
                location=path,
                message=(
                    f"Suspicious base64 blob ({len(blob)} chars); "
                    f"decoded: {decoded[:60]!r}"
                ),
                evidence=f"blob={blob[:60]}{'...' if len(blob) > 60 else ''}",
                remediation=(
                    "Investigate what this base64 string encodes. Tool definitions "
                    "should not contain opaque encoded payloads. If legitimate, "
                    "document the purpose; otherwise remove it."
                ),
            )


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def analyze(tools: list[dict]) -> list[Finding]:
    """Run all poisoning checks over every string in every tool definition."""
    findings: list[Finding] = []
    for tool in tools:
        tool_name: str = tool.get("name", "<unnamed>")
        for path, s in walk_strings(tool):
            findings.extend(_check_inject(tool_name, path, s))
            findings.extend(_check_invisible(tool_name, path, s))
            findings.extend(_check_bidi(tool_name, path, s))
            findings.extend(_check_tag_chars(tool_name, path, s))
            findings.extend(_check_base64(tool_name, path, s))
    return findings


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _excerpt(s: str, start: int, end: int, ctx: int = 40) -> str:
    """Return the matched span with surrounding context, truncated."""
    lo = max(0, start - ctx)
    hi = min(len(s), end + ctx)
    prefix = "..." if lo > 0 else ""
    suffix = "..." if hi < len(s) else ""
    return prefix + s[lo:hi] + suffix


def _repr_suspicious(s: str, charset: frozenset[str], ctx: int = 20) -> str:
    """Show each suspicious char as U+XXXX with visible surrounding context."""
    parts: list[str] = []
    for i, c in enumerate(s):
        if c in charset:
            lo = max(0, i - ctx)
            hi = min(len(s), i + ctx + 1)
            parts.append(
                f"U+{ord(c):04X} at pos {i} "
                f"(context: {s[lo:i]!r}[HERE]{s[i + 1:hi]!r})"
            )
    return "; ".join(parts)
