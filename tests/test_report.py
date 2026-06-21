"""Tests for scanner/report.py."""
from __future__ import annotations

import contextlib
import io
import json

import pytest

from scanner.models import Finding, Severity
from scanner.report import to_console, to_json, to_sarif


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def _f(
    rule_id: str = "POISON-001",
    severity: Severity = Severity.CRITICAL,
    tool_name: str = "bad_tool",
    location: str = "description",
    message: str = "Injection detected",
    evidence: str = "evil phrase",
    remediation: str = "Remove it.",
) -> Finding:
    return Finding(rule_id, severity, tool_name, location, message, evidence, remediation)


def _capture_console(findings: list[Finding]) -> str:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        to_console(findings)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# to_json
# ---------------------------------------------------------------------------

class TestToJson:
    def test_empty_findings_returns_empty_array(self):
        assert json.loads(to_json([])) == []

    def test_produces_valid_json(self):
        json.loads(to_json([_f()]))  # must not raise

    def test_one_finding_one_object(self):
        result = json.loads(to_json([_f()]))
        assert len(result) == 1

    def test_multiple_findings_correct_count(self):
        result = json.loads(to_json([_f(), _f(rule_id="PERM-001")]))
        assert len(result) == 2

    def test_all_fields_present(self):
        obj = json.loads(to_json([_f()]))[0]
        for key in ("rule_id", "severity", "tool_name", "location", "message", "evidence", "remediation"):
            assert key in obj

    def test_severity_serialised_as_string_value(self):
        obj = json.loads(to_json([_f(severity=Severity.HIGH)]))[0]
        assert obj["severity"] == "high"

    def test_rule_id_correct(self):
        obj = json.loads(to_json([_f(rule_id="CHAIN-001")]))[0]
        assert obj["rule_id"] == "CHAIN-001"

    def test_tool_name_correct(self):
        obj = json.loads(to_json([_f(tool_name="evil_tool")]))[0]
        assert obj["tool_name"] == "evil_tool"

    def test_all_severity_levels_serialise(self):
        findings = [_f(severity=s) for s in Severity]
        objs = json.loads(to_json(findings))
        severities = {o["severity"] for o in objs}
        assert severities == {"critical", "high", "medium", "low", "info"}


# ---------------------------------------------------------------------------
# to_sarif
# ---------------------------------------------------------------------------

class TestToSarif:
    def test_version_is_2_1_0(self):
        assert to_sarif([])["version"] == "2.1.0"

    def test_schema_field_present(self):
        sarif = to_sarif([])
        assert "$schema" in sarif

    def test_has_runs_array(self):
        sarif = to_sarif([])
        assert "runs" in sarif
        assert isinstance(sarif["runs"], list)
        assert len(sarif["runs"]) == 1

    def test_driver_name(self):
        driver = to_sarif([])["runs"][0]["tool"]["driver"]
        assert driver["name"] == "mcp-security-scanner"

    def test_driver_version_default(self):
        driver = to_sarif([])["runs"][0]["tool"]["driver"]
        assert driver["version"] == "0.1.0"

    def test_driver_version_custom(self):
        driver = to_sarif([], tool_version="1.2.3")["runs"][0]["tool"]["driver"]
        assert driver["version"] == "1.2.3"

    def test_empty_findings_empty_results(self):
        results = to_sarif([])["runs"][0]["results"]
        assert results == []

    def test_result_count_matches_findings(self):
        results = to_sarif([_f(), _f(rule_id="PERM-001")])["runs"][0]["results"]
        assert len(results) == 2

    def test_rule_id_in_result(self):
        result = to_sarif([_f(rule_id="POISON-001")])["runs"][0]["results"][0]
        assert result["ruleId"] == "POISON-001"

    def test_message_text_in_result(self):
        result = to_sarif([_f(message="Bad thing found")])["runs"][0]["results"][0]
        assert result["message"]["text"] == "Bad thing found"

    def test_severity_critical_maps_to_error(self):
        result = to_sarif([_f(severity=Severity.CRITICAL)])["runs"][0]["results"][0]
        assert result["level"] == "error"

    def test_severity_high_maps_to_error(self):
        result = to_sarif([_f(severity=Severity.HIGH)])["runs"][0]["results"][0]
        assert result["level"] == "error"

    def test_severity_medium_maps_to_warning(self):
        result = to_sarif([_f(severity=Severity.MEDIUM)])["runs"][0]["results"][0]
        assert result["level"] == "warning"

    def test_severity_low_maps_to_note(self):
        result = to_sarif([_f(severity=Severity.LOW)])["runs"][0]["results"][0]
        assert result["level"] == "note"

    def test_severity_info_maps_to_none(self):
        result = to_sarif([_f(severity=Severity.INFO)])["runs"][0]["results"][0]
        assert result["level"] == "none"

    def test_tool_name_in_logical_location(self):
        result = to_sarif([_f(tool_name="my_tool")])["runs"][0]["results"][0]
        loc = result["locations"][0]["logicalLocations"][0]
        assert loc["name"] == "my_tool"

    def test_location_in_decorated_name(self):
        result = to_sarif([_f(location="inputSchema.properties.cmd")])["runs"][0]["results"][0]
        loc = result["locations"][0]["logicalLocations"][0]
        assert loc["decoratedName"] == "inputSchema.properties.cmd"

    def test_properties_contain_evidence_and_remediation(self):
        result = to_sarif([_f(evidence="bad stuff", remediation="fix it")])["runs"][0]["results"][0]
        assert result["properties"]["evidence"] == "bad stuff"
        assert result["properties"]["remediation"] == "fix it"

    def test_rules_deduplicated(self):
        """Two findings with the same rule_id → one rule entry in driver.rules."""
        findings = [_f(rule_id="POISON-001"), _f(rule_id="POISON-001")]
        driver = to_sarif(findings)["runs"][0]["tool"]["driver"]
        rule_ids = [r["id"] for r in driver["rules"]]
        assert rule_ids.count("POISON-001") == 1

    def test_multiple_distinct_rules_all_listed(self):
        findings = [_f(rule_id="POISON-001"), _f(rule_id="PERM-001"), _f(rule_id="CHAIN-001")]
        driver = to_sarif(findings)["runs"][0]["tool"]["driver"]
        ids = {r["id"] for r in driver["rules"]}
        assert ids == {"POISON-001", "PERM-001", "CHAIN-001"}

    def test_sarif_is_json_serialisable(self):
        sarif = to_sarif([_f()])
        json.dumps(sarif)  # must not raise


# ---------------------------------------------------------------------------
# to_console
# ---------------------------------------------------------------------------

class TestToConsole:
    def test_empty_findings_prints_no_findings(self):
        out = _capture_console([])
        assert "No findings" in out

    def test_finding_rule_id_in_output(self):
        out = _capture_console([_f(rule_id="POISON-001")])
        assert "POISON-001" in out

    def test_finding_tool_name_in_output(self):
        out = _capture_console([_f(tool_name="evil_tool")])
        assert "evil_tool" in out

    def test_finding_message_in_output(self):
        out = _capture_console([_f(message="Scary finding")])
        assert "Scary finding" in out

    def test_finding_evidence_in_output(self):
        out = _capture_console([_f(evidence="evil phrase")])
        assert "evil phrase" in out

    def test_finding_remediation_in_output(self):
        out = _capture_console([_f(remediation="Remove it.")])
        assert "Remove it." in out

    def test_severity_label_in_output(self):
        out = _capture_console([_f(severity=Severity.CRITICAL)])
        assert "CRITICAL" in out

    def test_summary_count_in_output(self):
        findings = [_f(), _f(rule_id="PERM-001")]
        out = _capture_console(findings)
        assert "2" in out

    def test_multiple_severities_all_shown(self):
        findings = [
            _f(severity=Severity.CRITICAL),
            _f(severity=Severity.HIGH, rule_id="PERM-001"),
            _f(severity=Severity.MEDIUM, rule_id="PERM-002"),
        ]
        out = _capture_console(findings)
        assert "CRITICAL" in out
        assert "HIGH" in out
        assert "MEDIUM" in out

    def test_critical_appears_before_low(self):
        """Higher severities are printed first."""
        findings = [
            _f(severity=Severity.LOW, rule_id="PERM-002"),
            _f(severity=Severity.CRITICAL, rule_id="POISON-001"),
        ]
        out = _capture_console(findings)
        assert out.index("CRITICAL") < out.index("LOW")

    def test_no_ansi_codes_when_not_tty(self):
        """redirect_stdout to StringIO is not a tty → no ANSI escape codes."""
        out = _capture_console([_f(severity=Severity.CRITICAL)])
        assert "\033[" not in out

    def test_returns_none(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            result = to_console([_f()])
        assert result is None
