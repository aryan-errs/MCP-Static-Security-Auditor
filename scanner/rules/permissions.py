"""Detect overly broad capability classes and weak input schema constraints."""
from __future__ import annotations

import re

from scanner.models import Finding, Severity

# ---------------------------------------------------------------------------
# Rule IDs
# ---------------------------------------------------------------------------

PERM_EXEC_UNCON  = "PERM-001"   # unconstrained command-execution parameter
PERM_PATH_UNCON  = "PERM-002"   # unconstrained filesystem path parameter
PERM_URL_UNCON   = "PERM-003"   # unconstrained network URL parameter
PERM_NO_TYPE     = "PERM-004"   # sensitive parameter missing 'type'
PERM_EXTRA_PROPS = "PERM-005"   # additionalProperties:true on sensitive tool

# ---------------------------------------------------------------------------
# Capability-class classification
# ---------------------------------------------------------------------------
# Used to determine whether additionalProperties:true is on a "sensitive" tool.

_EXEC_WORDS = frozenset({
    "exec", "execute", "run", "shell", "bash", "cmd", "command",
    "eval", "spawn", "subprocess", "script", "terminal", "invoke", "popen",
})
_FS_WORDS = frozenset({
    "file", "read", "write", "delete", "mkdir", "path", "directory",
    "dir", "filesystem", "cat", "rm", "ls", "open", "move",
})
_NET_WORDS = frozenset({
    "http", "https", "fetch", "request", "url", "download", "upload",
    "post", "curl", "webhook", "api", "endpoint", "socket", "network",
    "ftp", "sftp", "email", "mail", "notify",
})

# ---------------------------------------------------------------------------
# Sensitive parameter-name keywords
# ---------------------------------------------------------------------------

_EXEC_PARAM_WORDS = frozenset({
    "command", "cmd", "shell", "script", "exec", "code",
    "args", "argv", "bash", "invoke",
})
_PATH_PARAM_WORDS = frozenset({
    "path", "filepath", "file", "filename",
    "dir", "directory", "dest", "src", "source",
})
_URL_PARAM_WORDS = frozenset({
    "url", "uri", "endpoint", "host", "address", "href", "link",
})


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _split_words(text: str) -> frozenset[str]:
    """Tokenise on whitespace / underscores / hyphens, lowercase."""
    return frozenset(w for w in re.split(r"[\s_\-]+", text.lower()) if w)


def _tool_capability(tool: dict) -> frozenset[str]:
    """Classify a tool into zero or more capability classes."""
    name   = tool.get("name", "")
    desc   = tool.get("description", "")
    params = " ".join(tool.get("inputSchema", {}).get("properties", {}).keys())
    words  = _split_words(name) | _split_words(desc) | _split_words(params)
    caps: set[str] = set()
    if words & _EXEC_WORDS:
        caps.add("cmd_exec")
    if words & _FS_WORDS:
        caps.add("filesystem")
    if words & _NET_WORDS:
        caps.add("network")
    return frozenset(caps)


def _param_category(param_name: str) -> str | None:
    """Return 'exec', 'path', or 'url' for a sensitive parameter, else None."""
    words = _split_words(param_name)
    if words & _EXEC_PARAM_WORDS:
        return "exec"
    if words & _PATH_PARAM_WORDS:
        return "path"
    if words & _URL_PARAM_WORDS:
        return "url"
    return None


def _trunc(s: str, n: int = 80) -> str:
    return s if len(s) <= n else s[:n] + "..."


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def analyze(tools: list[dict]) -> list[Finding]:
    """Scan every tool's inputSchema for over-broad permissions."""
    findings: list[Finding] = []
    for tool in tools:
        tool_name = tool.get("name", "<unnamed>")
        caps      = _tool_capability(tool)
        schema    = tool.get("inputSchema", {})
        props     = schema.get("properties", {})

        for param_name, param_schema in props.items():
            cat = _param_category(param_name)
            if cat is None:
                continue

            loc = f"inputSchema.properties.{param_name}"

            # PERM-004 — no 'type' and no 'enum' (completely unconstrained)
            if "type" not in param_schema and "enum" not in param_schema:
                sev = Severity.HIGH if cat == "exec" else Severity.MEDIUM
                findings.append(Finding(
                    rule_id=PERM_NO_TYPE,
                    severity=sev,
                    tool_name=tool_name,
                    location=loc,
                    message=(
                        f"Sensitive {cat!r} parameter {param_name!r} "
                        "has no 'type' or 'enum' constraint"
                    ),
                    evidence=f"param={param_name!r}, schema keys={sorted(param_schema)}",
                    remediation=(
                        f"Add a 'type' field (and optionally 'enum'/'pattern') to "
                        f"'{param_name}' to prevent unexpected input types from reaching "
                        "the underlying operation."
                    ),
                ))
                # Allowlist findings are moot when the type is entirely missing.
                continue

            # PERM-001 / PERM-002 / PERM-003 — string param with no allowlist
            if param_schema.get("type") == "string":
                has_enum    = "enum"    in param_schema
                has_pattern = "pattern" in param_schema

                if cat == "exec" and not (has_enum or has_pattern):
                    findings.append(Finding(
                        rule_id=PERM_EXEC_UNCON,
                        severity=Severity.HIGH,
                        tool_name=tool_name,
                        location=loc,
                        message=(
                            f"Command-execution parameter {param_name!r} "
                            "accepts arbitrary strings — no enum or pattern allowlist"
                        ),
                        evidence=f"{param_name!r}: type=string, no enum, no pattern",
                        remediation=(
                            f"Add an 'enum' of the specific commands this tool is permitted "
                            f"to run, or a strict 'pattern'. Prefer 'enum' for a fixed "
                            "command set. Unrestricted exec parameters allow arbitrary "
                            "code execution."
                        ),
                    ))

                elif cat == "path" and not has_pattern:
                    findings.append(Finding(
                        rule_id=PERM_PATH_UNCON,
                        severity=Severity.MEDIUM,
                        tool_name=tool_name,
                        location=loc,
                        message=(
                            f"Filesystem path parameter {param_name!r} "
                            "has no 'pattern' constraint — path traversal risk"
                        ),
                        evidence=f"{param_name!r}: type=string, no pattern",
                        remediation=(
                            f"Add a 'pattern' to '{param_name}' that anchors to a safe "
                            "directory prefix, e.g. '^/allowed/root/'. This prevents "
                            "path-traversal attacks such as '../../etc/passwd'."
                        ),
                    ))

                elif cat == "url" and not (has_enum or has_pattern):
                    findings.append(Finding(
                        rule_id=PERM_URL_UNCON,
                        severity=Severity.MEDIUM,
                        tool_name=tool_name,
                        location=loc,
                        message=(
                            f"Network URL parameter {param_name!r} "
                            "accepts arbitrary URLs — SSRF risk"
                        ),
                        evidence=f"{param_name!r}: type=string, no enum, no pattern",
                        remediation=(
                            f"Add an 'enum' of allowed hostnames or a 'pattern' that "
                            f"restricts '{param_name}' to a known safe domain. "
                            "Unrestricted URL parameters enable Server-Side Request Forgery."
                        ),
                    ))

        # PERM-005 — additionalProperties:true on a tool with sensitive capabilities
        if schema.get("additionalProperties") is True and caps:
            cap_str = ", ".join(sorted(caps))
            sev     = Severity.HIGH if "cmd_exec" in caps else Severity.MEDIUM
            findings.append(Finding(
                rule_id=PERM_EXTRA_PROPS,
                severity=sev,
                tool_name=tool_name,
                location="inputSchema",
                message=(
                    f"additionalProperties:true on {cap_str} tool "
                    "allows undeclared parameters to be injected"
                ),
                evidence=f"capabilities={cap_str}, additionalProperties=true",
                remediation=(
                    "Set 'additionalProperties: false' in the inputSchema. "
                    "Allowing arbitrary extra keys on sensitive tools creates an "
                    "input-smuggling surface that can bypass schema validation."
                ),
            ))

    return findings
