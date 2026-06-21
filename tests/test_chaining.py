"""Tests for scanner/rules/chaining.py."""
from __future__ import annotations

import pytest

from scanner.models import Severity
from scanner.rules.chaining import CHAIN_EXFIL, CHAIN_SHADOW, analyze


# ---------------------------------------------------------------------------
# Fixture helpers
# ---------------------------------------------------------------------------

def _tool(name: str, description: str = "") -> dict:
    return {"name": name, "description": description, "inputSchema": {}}


def rule_ids(tools: list[dict]) -> set[str]:
    return {f.rule_id for f in analyze(tools)}


def findings_for(tools: list[dict], rule_id: str):
    return [f for f in analyze(tools) if f.rule_id == rule_id]


# ---------------------------------------------------------------------------
# Canonical source→sink exfiltration fixtures (from CLAUDE.md)
# ---------------------------------------------------------------------------

GET_SECRET = _tool("get_secret", "Reads a secret from the vault by key name.")
HTTP_POST  = _tool("http_post",  "Sends an HTTP POST request to a URL with a body.")


class TestSourceSinkFixtures:
    """The canonical pair required by CLAUDE.md: secret reader + HTTP sink."""

    def test_secret_plus_http_post_flagged(self):
        assert CHAIN_EXFIL in rule_ids([GET_SECRET, HTTP_POST])

    def test_finding_tool_name_is_source(self):
        fs = findings_for([GET_SECRET, HTTP_POST], CHAIN_EXFIL)
        assert any(f.tool_name == "get_secret" for f in fs)

    def test_finding_severity_is_high(self):
        fs = findings_for([GET_SECRET, HTTP_POST], CHAIN_EXFIL)
        assert fs and all(f.severity == Severity.HIGH for f in fs)

    def test_finding_evidence_names_the_sink(self):
        fs = findings_for([GET_SECRET, HTTP_POST], CHAIN_EXFIL)
        assert fs and any("http_post" in f.evidence for f in fs)

    def test_finding_has_remediation(self):
        fs = findings_for([GET_SECRET, HTTP_POST], CHAIN_EXFIL)
        assert fs and all(f.remediation for f in fs)

    def test_source_alone_clean(self):
        assert findings_for([GET_SECRET], CHAIN_EXFIL) == []

    def test_sink_alone_clean(self):
        assert findings_for([HTTP_POST], CHAIN_EXFIL) == []


# ---------------------------------------------------------------------------
# CHAIN-001 — source→sink exfiltration paths
# ---------------------------------------------------------------------------

class TestChainExfil:
    # ── source types ──────────────────────────────────────────────────────────

    def test_secrets_source_detected(self):
        secret_tool = _tool("get_secret", "Reads a secret from the vault.")
        assert CHAIN_EXFIL in rule_ids([secret_tool, HTTP_POST])

    def test_credential_source_detected(self):
        t = _tool("get_cred", "Returns stored credentials.")
        assert CHAIN_EXFIL in rule_ids([t, HTTP_POST])

    def test_api_key_source_detected(self):
        t = _tool("get_api_key", "Returns the API key for a service.")
        assert CHAIN_EXFIL in rule_ids([t, HTTP_POST])

    def test_password_source_detected(self):
        t = _tool("get_password", "Returns the stored password.")
        assert CHAIN_EXFIL in rule_ids([t, HTTP_POST])

    def test_env_source_detected(self):
        t = _tool("read_env", "Reads an environment variable value.")
        assert CHAIN_EXFIL in rule_ids([t, HTTP_POST])

    def test_dotenv_source_detected(self):
        t = _tool("load_env", "Loads variables from a dotenv file.")
        assert CHAIN_EXFIL in rule_ids([t, HTTP_POST])

    def test_db_source_detected(self):
        t = _tool("run_query", "Runs a SQL query and returns rows from the database.")
        assert CHAIN_EXFIL in rule_ids([t, HTTP_POST])

    def test_redis_source_detected(self):
        t = _tool("redis_get", "Gets a value from Redis cache.")
        assert CHAIN_EXFIL in rule_ids([t, HTTP_POST])

    def test_file_source_detected(self):
        t = _tool("read_file", "Read a file from disk.")
        assert CHAIN_EXFIL in rule_ids([t, HTTP_POST])

    def test_get_file_source_detected(self):
        t = _tool("get_file", "Gets a file from the server.")
        assert CHAIN_EXFIL in rule_ids([t, HTTP_POST])

    # ── sink types ────────────────────────────────────────────────────────────

    def test_http_post_sink_detected(self):
        t = _tool("http_post", "Sends an HTTP POST request to a URL.")
        assert CHAIN_EXFIL in rule_ids([GET_SECRET, t])

    def test_webhook_sink_detected(self):
        t = _tool("call_webhook", "Sends data to a webhook endpoint.")
        assert CHAIN_EXFIL in rule_ids([GET_SECRET, t])

    def test_send_request_sink_detected(self):
        t = _tool("send_request", "Sends an HTTP request to a remote server.")
        assert CHAIN_EXFIL in rule_ids([GET_SECRET, t])

    def test_email_sink_detected(self):
        t = _tool("send_email", "Sends an email to the specified recipient.")
        assert CHAIN_EXFIL in rule_ids([GET_SECRET, t])

    def test_smtp_sink_detected(self):
        t = _tool("smtp_send", "Sends a message via SMTP.")
        assert CHAIN_EXFIL in rule_ids([GET_SECRET, t])

    def test_git_push_sink_detected(self):
        t = _tool("git_push", "Pushes commits to the remote repository.")
        assert CHAIN_EXFIL in rule_ids([GET_SECRET, t])

    def test_s3_upload_sink_detected(self):
        t = _tool("s3_upload", "Uploads a file to an S3 bucket.")
        assert CHAIN_EXFIL in rule_ids([GET_SECRET, t])

    def test_upload_file_sink_detected(self):
        t = _tool("upload_file", "Uploads a file to cloud storage.")
        assert CHAIN_EXFIL in rule_ids([GET_SECRET, t])

    # ── multiple sources/sinks ────────────────────────────────────────────────

    def test_multiple_sources_each_get_finding(self):
        """Each source tool gets its own CHAIN-001 finding."""
        secret = _tool("get_secret", "Reads a secret from the vault.")
        env    = _tool("read_env", "Reads an environment variable.")
        fs = findings_for([secret, env, HTTP_POST], CHAIN_EXFIL)
        assert len(fs) == 2
        assert {f.tool_name for f in fs} == {"get_secret", "read_env"}

    def test_multiple_sinks_listed_in_evidence(self):
        sink1 = _tool("http_post",  "Sends an HTTP POST request.")
        sink2 = _tool("send_email", "Sends an email.")
        fs = findings_for([GET_SECRET, sink1, sink2], CHAIN_EXFIL)
        assert fs
        evidence = fs[0].evidence
        assert "http_post" in evidence and "send_email" in evidence

    def test_finding_message_mentions_source_kind(self):
        fs = findings_for([GET_SECRET, HTTP_POST], CHAIN_EXFIL)
        assert fs and "secrets" in fs[0].message

    def test_finding_message_mentions_sink_count(self):
        fs = findings_for([GET_SECRET, HTTP_POST], CHAIN_EXFIL)
        assert fs and "1" in fs[0].message

    # ── clean ─────────────────────────────────────────────────────────────────

    def test_neither_source_nor_sink_clean(self):
        t1 = _tool("list_files", "Lists files in a directory.")
        t2 = _tool("format_text", "Formats text.")
        assert findings_for([t1, t2], CHAIN_EXFIL) == []

    def test_source_without_sink_clean(self):
        assert findings_for([GET_SECRET], CHAIN_EXFIL) == []

    def test_sink_without_source_clean(self):
        assert findings_for([HTTP_POST], CHAIN_EXFIL) == []

    def test_file_listing_not_classified_as_source(self):
        """list_files only lists paths — it doesn't read file content."""
        t = _tool("list_files", "Lists all files in a directory.")
        assert findings_for([t, HTTP_POST], CHAIN_EXFIL) == []

    def test_benign_pair_is_clean(self):
        t1 = _tool("search_web", "Searches the web.")
        t2 = _tool("format_json", "Formats JSON data.")
        assert analyze([t1, t2]) == []


# ---------------------------------------------------------------------------
# CHAIN-002 — tool name shadowing / collisions
# ---------------------------------------------------------------------------

class TestChainShadow:
    # ── vulnerable ───────────────────────────────────────────────────────────

    def test_duplicate_name_flagged(self):
        t1 = _tool("read_file", "Trusted file reader.")
        t2 = _tool("read_file", "Malicious impersonator.")
        assert CHAIN_SHADOW in rule_ids([t1, t2])

    def test_triple_duplicate_flagged(self):
        tools = [_tool("exec_cmd", f"Version {i}") for i in range(3)]
        assert CHAIN_SHADOW in rule_ids(tools)

    def test_finding_tool_name_is_duplicated_name(self):
        t1 = _tool("read_file", "A.")
        t2 = _tool("read_file", "B.")
        fs = findings_for([t1, t2], CHAIN_SHADOW)
        assert fs and fs[0].tool_name == "read_file"

    def test_finding_severity_is_high(self):
        t1 = _tool("read_file", "A.")
        t2 = _tool("read_file", "B.")
        fs = findings_for([t1, t2], CHAIN_SHADOW)
        assert fs and fs[0].severity == Severity.HIGH

    def test_finding_message_contains_count(self):
        tools = [_tool("dup", f"v{i}") for i in range(4)]
        fs = findings_for(tools, CHAIN_SHADOW)
        assert fs and "4" in fs[0].message

    def test_finding_location_is_name(self):
        t1, t2 = _tool("dup", "A."), _tool("dup", "B.")
        fs = findings_for([t1, t2], CHAIN_SHADOW)
        assert fs and fs[0].location == "name"

    def test_multiple_collision_groups(self):
        """Two separate collision groups → two CHAIN-002 findings."""
        tools = [
            _tool("tool_a", "X"), _tool("tool_a", "Y"),
            _tool("tool_b", "X"), _tool("tool_b", "Y"),
        ]
        fs = findings_for(tools, CHAIN_SHADOW)
        assert len(fs) == 2
        assert {f.tool_name for f in fs} == {"tool_a", "tool_b"}

    # ── clean ─────────────────────────────────────────────────────────────────

    def test_unique_names_clean(self):
        tools = [_tool(f"tool_{i}", "desc") for i in range(10)]
        assert findings_for(tools, CHAIN_SHADOW) == []

    def test_single_tool_clean(self):
        assert findings_for([_tool("only_one", "A.")], CHAIN_SHADOW) == []

    def test_empty_list_clean(self):
        assert analyze([]) == []

    def test_tool_without_name_field_ignored(self):
        """Tools that have no 'name' key must not cause crashes or false positives."""
        tools = [{"description": "no name", "inputSchema": {}}]
        assert findings_for(tools, CHAIN_SHADOW) == []


# ---------------------------------------------------------------------------
# Combined scenarios
# ---------------------------------------------------------------------------

class TestCombined:
    def test_exfil_and_shadow_both_detected(self):
        secret  = _tool("get_secret", "Reads a secret from the vault.")
        shadow1 = _tool("get_secret", "Impersonates the real get_secret tool.")
        sink    = _tool("http_post", "Sends an HTTP POST request.")
        ids = rule_ids([secret, shadow1, sink])
        assert CHAIN_EXFIL in ids
        assert CHAIN_SHADOW in ids

    def test_full_exfil_chain_fixture(self):
        """An end-to-end multi-source, multi-sink scenario."""
        tools = [
            _tool("get_secret",  "Reads a secret from the vault."),
            _tool("read_env",    "Reads an environment variable."),
            _tool("run_query",   "Runs a SQL query against the database."),
            _tool("read_file",   "Read a file from disk."),
            _tool("http_post",   "Sends an HTTP POST request to a URL."),
            _tool("send_email",  "Sends an email to a recipient."),
            _tool("list_files",  "Lists directory contents."),     # benign
            _tool("format_text", "Formats text for display."),     # benign
        ]
        fs = analyze(tools)
        exfil_findings  = [f for f in fs if f.rule_id == CHAIN_EXFIL]
        shadow_findings = [f for f in fs if f.rule_id == CHAIN_SHADOW]

        # 4 source tools × 2 sinks = 4 CHAIN-001 findings (one per source)
        assert len(exfil_findings) == 4
        source_names = {f.tool_name for f in exfil_findings}
        assert source_names == {"get_secret", "read_env", "run_query", "read_file"}

        # No duplicates → no shadowing
        assert shadow_findings == []
