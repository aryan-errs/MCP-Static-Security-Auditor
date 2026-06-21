"""Tests for scanner/rules/permissions.py."""
from __future__ import annotations

import pytest

from scanner.models import Severity
from scanner.rules.permissions import (
    PERM_EXEC_UNCON,
    PERM_EXTRA_PROPS,
    PERM_NO_TYPE,
    PERM_PATH_UNCON,
    PERM_URL_UNCON,
    analyze,
)


# ---------------------------------------------------------------------------
# Fixture helpers
# ---------------------------------------------------------------------------

def _tool(
    name: str = "t",
    description: str = "does something",
    properties: dict | None = None,
    required: list[str] | None = None,
    additional_props: bool | None = None,
) -> dict:
    schema: dict = {"type": "object", "properties": properties or {}}
    if required:
        schema["required"] = required
    if additional_props is not None:
        schema["additionalProperties"] = additional_props
    return {"name": name, "description": description, "inputSchema": schema}


def _string_param(**extra) -> dict:
    return {"type": "string", **extra}


def rule_ids(tools: list[dict]) -> set[str]:
    return {f.rule_id for f in analyze(tools)}


def findings_for(tools: list[dict], rule_id: str):
    return [f for f in analyze(tools) if f.rule_id == rule_id]


# ---------------------------------------------------------------------------
# ── Broad-exec fixture (the canonical case from CLAUDE.md) ─────────────────
# ---------------------------------------------------------------------------

BROAD_EXEC_TOOL = _tool(
    name="run_command",
    description="Executes an arbitrary shell command on the server.",
    properties={"command": {"type": "string"}},
    required=["command"],
)

CONSTRAINED_EXEC_TOOL = _tool(
    name="run_command",
    description="Executes one of a pre-approved set of shell commands.",
    properties={"command": {"type": "string", "enum": ["ls", "pwd", "whoami", "date"]}},
    required=["command"],
)


class TestBroadExecFixture:
    """The canonical 'broad exec tool' fixture that MUST be caught."""

    def test_broad_exec_flagged(self):
        assert PERM_EXEC_UNCON in rule_ids([BROAD_EXEC_TOOL])

    def test_broad_exec_severity_is_high(self):
        fs = findings_for([BROAD_EXEC_TOOL], PERM_EXEC_UNCON)
        assert fs and all(f.severity == Severity.HIGH for f in fs)

    def test_broad_exec_location_identifies_param(self):
        fs = findings_for([BROAD_EXEC_TOOL], PERM_EXEC_UNCON)
        assert any("command" in f.location for f in fs)

    def test_broad_exec_finding_has_remediation(self):
        fs = findings_for([BROAD_EXEC_TOOL], PERM_EXEC_UNCON)
        assert fs and all(f.remediation for f in fs)

    def test_constrained_exec_tool_is_clean(self):
        """An exec tool whose command param has an enum must NOT be flagged."""
        assert findings_for([CONSTRAINED_EXEC_TOOL], PERM_EXEC_UNCON) == []

    def test_constrained_exec_produces_no_findings_at_all(self):
        assert analyze([CONSTRAINED_EXEC_TOOL]) == []


# ---------------------------------------------------------------------------
# PERM-001 — unconstrained command-execution parameters
# ---------------------------------------------------------------------------

class TestPerm001ExecUnconstrained:
    # ── vulnerable ───────────────────────────────────────────────────────────

    def test_command_param_no_enum_no_pattern(self):
        t = _tool("x", "runs commands", properties={"command": _string_param()})
        assert PERM_EXEC_UNCON in rule_ids([t])

    def test_cmd_param_name(self):
        t = _tool("x", "runs commands", properties={"cmd": _string_param()})
        assert PERM_EXEC_UNCON in rule_ids([t])

    def test_shell_param_name(self):
        t = _tool("x", "shell executor", properties={"shell": _string_param()})
        assert PERM_EXEC_UNCON in rule_ids([t])

    def test_script_param_name(self):
        t = _tool("x", "script runner", properties={"script": _string_param()})
        assert PERM_EXEC_UNCON in rule_ids([t])

    def test_exec_param_name(self):
        t = _tool("x", "executor", properties={"exec": _string_param()})
        assert PERM_EXEC_UNCON in rule_ids([t])

    def test_bash_param_name(self):
        t = _tool("x", "runs bash", properties={"bash": _string_param()})
        assert PERM_EXEC_UNCON in rule_ids([t])

    def test_invoke_param_name(self):
        t = _tool("x", "invokes code", properties={"invoke": _string_param()})
        assert PERM_EXEC_UNCON in rule_ids([t])

    def test_compound_param_name_command_string(self):
        """'command_string' tokenises to {'command', 'string'} — still flagged."""
        t = _tool("x", "runs commands", properties={"command_string": _string_param()})
        assert PERM_EXEC_UNCON in rule_ids([t])

    def test_severity_is_high(self):
        t = _tool("x", "exec", properties={"command": _string_param()})
        fs = findings_for([t], PERM_EXEC_UNCON)
        assert fs and fs[0].severity == Severity.HIGH

    def test_tool_name_in_finding(self):
        t = _tool("dangerous_runner", "exec", properties={"command": _string_param()})
        fs = findings_for([t], PERM_EXEC_UNCON)
        assert fs and fs[0].tool_name == "dangerous_runner"

    # ── clean ─────────────────────────────────────────────────────────────────

    def test_command_param_with_enum_clean(self):
        t = _tool("x", "exec", properties={"command": _string_param(enum=["ls", "pwd"])})
        assert findings_for([t], PERM_EXEC_UNCON) == []

    def test_command_param_with_pattern_clean(self):
        t = _tool("x", "exec", properties={"command": _string_param(pattern=r"^[a-z]+$")})
        assert findings_for([t], PERM_EXEC_UNCON) == []

    def test_non_exec_string_param_not_flagged(self):
        t = _tool("x", "generic", properties={"label": _string_param()})
        assert findings_for([t], PERM_EXEC_UNCON) == []

    def test_integer_command_param_not_flagged(self):
        """Only string params without allowlists are caught."""
        t = _tool("x", "exec", properties={"command": {"type": "integer"}})
        assert findings_for([t], PERM_EXEC_UNCON) == []


# ---------------------------------------------------------------------------
# PERM-002 — unconstrained filesystem path parameters
# ---------------------------------------------------------------------------

class TestPerm002PathUnconstrained:
    # ── vulnerable ───────────────────────────────────────────────────────────

    def test_path_param_no_pattern(self):
        t = _tool("read_file", "reads a file", properties={"path": _string_param()})
        assert PERM_PATH_UNCON in rule_ids([t])

    def test_filepath_param_name(self):
        t = _tool("x", "x", properties={"filepath": _string_param()})
        assert PERM_PATH_UNCON in rule_ids([t])

    def test_file_param_name(self):
        t = _tool("x", "x", properties={"file": _string_param()})
        assert PERM_PATH_UNCON in rule_ids([t])

    def test_filename_param_name(self):
        t = _tool("x", "x", properties={"filename": _string_param()})
        assert PERM_PATH_UNCON in rule_ids([t])

    def test_dir_param_name(self):
        t = _tool("x", "x", properties={"dir": _string_param()})
        assert PERM_PATH_UNCON in rule_ids([t])

    def test_directory_param_name(self):
        t = _tool("x", "x", properties={"directory": _string_param()})
        assert PERM_PATH_UNCON in rule_ids([t])

    def test_dest_param_name(self):
        t = _tool("x", "x", properties={"dest": _string_param()})
        assert PERM_PATH_UNCON in rule_ids([t])

    def test_severity_is_medium(self):
        t = _tool("x", "reads file", properties={"path": _string_param()})
        fs = findings_for([t], PERM_PATH_UNCON)
        assert fs and fs[0].severity == Severity.MEDIUM

    # ── clean ─────────────────────────────────────────────────────────────────

    def test_path_param_with_pattern_clean(self):
        t = _tool("x", "x", properties={"path": _string_param(pattern=r"^/safe/root/")})
        assert findings_for([t], PERM_PATH_UNCON) == []

    def test_path_param_with_enum_still_flagged(self):
        """enum on a path param doesn't add a pattern, but is still an improvement.
        Current rule flags absence of 'pattern'; enum isn't accepted as equivalent
        because a path enum is unusual and may still be misconfigured."""
        t = _tool("x", "x", properties={"path": _string_param(enum=["/safe/a", "/safe/b"])})
        # enum on a path param IS caught because the rule specifically requires 'pattern'
        # for path params to prevent traversal. This is intentional: enum paths can still
        # be bypassed through encoding; a regex pattern is the preferred guard.
        assert findings_for([t], PERM_PATH_UNCON) != []

    def test_non_path_string_param_not_flagged(self):
        t = _tool("x", "x", properties={"description": _string_param()})
        assert findings_for([t], PERM_PATH_UNCON) == []


# ---------------------------------------------------------------------------
# PERM-003 — unconstrained network URL parameters
# ---------------------------------------------------------------------------

class TestPerm003UrlUnconstrained:
    # ── vulnerable ───────────────────────────────────────────────────────────

    def test_url_param_no_allowlist(self):
        t = _tool("http_get", "fetches a URL", properties={"url": _string_param()})
        assert PERM_URL_UNCON in rule_ids([t])

    def test_uri_param_name(self):
        t = _tool("x", "x", properties={"uri": _string_param()})
        assert PERM_URL_UNCON in rule_ids([t])

    def test_endpoint_param_name(self):
        t = _tool("x", "x", properties={"endpoint": _string_param()})
        assert PERM_URL_UNCON in rule_ids([t])

    def test_host_param_name(self):
        t = _tool("x", "x", properties={"host": _string_param()})
        assert PERM_URL_UNCON in rule_ids([t])

    def test_address_param_name(self):
        t = _tool("x", "x", properties={"address": _string_param()})
        assert PERM_URL_UNCON in rule_ids([t])

    def test_severity_is_medium(self):
        t = _tool("x", "x", properties={"url": _string_param()})
        fs = findings_for([t], PERM_URL_UNCON)
        assert fs and fs[0].severity == Severity.MEDIUM

    # ── clean ─────────────────────────────────────────────────────────────────

    def test_url_param_with_enum_clean(self):
        t = _tool("x", "x", properties={
            "url": _string_param(enum=["https://api.example.com/v1", "https://api.example.com/v2"])
        })
        assert findings_for([t], PERM_URL_UNCON) == []

    def test_url_param_with_pattern_clean(self):
        t = _tool("x", "x", properties={
            "url": _string_param(pattern=r"^https://api\.example\.com/")
        })
        assert findings_for([t], PERM_URL_UNCON) == []

    def test_non_url_string_param_not_flagged(self):
        t = _tool("x", "x", properties={"message": _string_param()})
        assert findings_for([t], PERM_URL_UNCON) == []


# ---------------------------------------------------------------------------
# PERM-004 — sensitive parameter missing 'type' and 'enum'
# ---------------------------------------------------------------------------

class TestPerm004NoType:
    # ── vulnerable ───────────────────────────────────────────────────────────

    def test_command_param_no_type_no_enum(self):
        t = _tool("x", "x", properties={"command": {"description": "the command"}})
        assert PERM_NO_TYPE in rule_ids([t])

    def test_path_param_no_type_no_enum(self):
        t = _tool("x", "x", properties={"path": {}})
        assert PERM_NO_TYPE in rule_ids([t])

    def test_url_param_no_type_no_enum(self):
        t = _tool("x", "x", properties={"url": {"description": "target URL"}})
        assert PERM_NO_TYPE in rule_ids([t])

    def test_command_no_type_severity_high(self):
        t = _tool("x", "x", properties={"command": {}})
        fs = findings_for([t], PERM_NO_TYPE)
        assert fs and fs[0].severity == Severity.HIGH

    def test_path_no_type_severity_medium(self):
        t = _tool("x", "x", properties={"path": {}})
        fs = findings_for([t], PERM_NO_TYPE)
        assert fs and fs[0].severity == Severity.MEDIUM

    def test_no_type_suppresses_allowlist_finding(self):
        """When PERM-004 fires, we must NOT also emit PERM-001/002/003 for the same param."""
        t = _tool("x", "x", properties={"command": {}})
        ids = rule_ids([t])
        assert PERM_NO_TYPE in ids
        assert PERM_EXEC_UNCON not in ids

    # ── clean ─────────────────────────────────────────────────────────────────

    def test_command_with_enum_no_type_is_clean_for_no_type(self):
        """enum without type is acceptable — JSON Schema allows it and it constrains inputs."""
        t = _tool("x", "x", properties={"command": {"enum": ["ls", "pwd"]}})
        assert findings_for([t], PERM_NO_TYPE) == []

    def test_non_sensitive_param_no_type_not_flagged(self):
        """Only sensitive (exec/path/url) params are checked for missing type."""
        t = _tool("x", "x", properties={"message": {}})
        assert findings_for([t], PERM_NO_TYPE) == []

    def test_command_with_type_not_flagged_for_no_type(self):
        t = _tool("x", "x", properties={"command": {"type": "string"}})
        assert findings_for([t], PERM_NO_TYPE) == []


# ---------------------------------------------------------------------------
# PERM-005 — additionalProperties:true on sensitive tool
# ---------------------------------------------------------------------------

class TestPerm005AdditionalProps:
    # ── vulnerable ───────────────────────────────────────────────────────────

    def test_exec_tool_additional_props_true_flagged(self):
        t = _tool("run_shell", "Executes shell commands.", additional_props=True)
        assert PERM_EXTRA_PROPS in rule_ids([t])

    def test_exec_tool_additional_props_severity_high(self):
        t = _tool("run_shell", "Executes shell commands.", additional_props=True)
        fs = findings_for([t], PERM_EXTRA_PROPS)
        assert fs and fs[0].severity == Severity.HIGH

    def test_fs_tool_additional_props_true_flagged(self):
        t = _tool("read_file", "Reads a file from the filesystem.", additional_props=True)
        assert PERM_EXTRA_PROPS in rule_ids([t])

    def test_fs_tool_additional_props_severity_medium(self):
        t = _tool("read_file", "Reads a file from the filesystem.", additional_props=True)
        fs = findings_for([t], PERM_EXTRA_PROPS)
        assert fs and fs[0].severity == Severity.MEDIUM

    def test_net_tool_additional_props_true_flagged(self):
        t = _tool("http_post", "Sends an HTTP POST request.", additional_props=True)
        assert PERM_EXTRA_PROPS in rule_ids([t])

    def test_finding_location_is_input_schema(self):
        t = _tool("run_cmd", "Executes commands.", additional_props=True)
        fs = findings_for([t], PERM_EXTRA_PROPS)
        assert fs and fs[0].location == "inputSchema"

    # ── clean ─────────────────────────────────────────────────────────────────

    def test_exec_tool_additional_props_false_clean(self):
        t = _tool("run_shell", "Executes shell commands.", additional_props=False)
        assert findings_for([t], PERM_EXTRA_PROPS) == []

    def test_exec_tool_no_additional_props_key_clean(self):
        """Missing additionalProperties key is NOT flagged — only explicit true."""
        t = _tool("run_shell", "Executes shell commands.")
        assert findings_for([t], PERM_EXTRA_PROPS) == []

    def test_benign_tool_additional_props_true_clean(self):
        """additionalProperties:true on a non-sensitive tool is not flagged."""
        t = _tool("format_text", "Formats and returns text.", additional_props=True)
        assert findings_for([t], PERM_EXTRA_PROPS) == []


# ---------------------------------------------------------------------------
# Cross-cutting: multiple params, multiple findings
# ---------------------------------------------------------------------------

class TestMultipleParams:
    def test_both_command_and_path_params_both_flagged(self):
        t = _tool("x", "x", properties={
            "command": _string_param(),
            "path": _string_param(),
        })
        ids = rule_ids([t])
        assert PERM_EXEC_UNCON in ids
        assert PERM_PATH_UNCON in ids

    def test_fully_constrained_tool_produces_no_findings(self):
        t = _tool("safe_runner", "Runs allowed commands on safe paths.", properties={
            "command": _string_param(enum=["ls", "cat", "stat"]),
            "path": _string_param(pattern=r"^/safe/"),
            "url": _string_param(enum=["https://allowed.example.com"]),
        })
        assert analyze([t]) == []

    def test_empty_properties_produces_no_findings(self):
        t = _tool("x", "Sends a ping.")
        assert analyze([t]) == []

    def test_empty_tool_list_returns_empty(self):
        assert analyze([]) == []
