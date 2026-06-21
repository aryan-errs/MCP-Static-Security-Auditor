import pytest
from scanner.models import Finding, Severity


class TestSeverityOrdering:
    def test_full_ascending_order(self):
        ordered = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
        assert ordered == sorted(ordered)

    def test_full_descending_order(self):
        desc = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
        assert desc == sorted(desc, reverse=True)

    def test_info_lt_critical(self):
        assert Severity.INFO < Severity.CRITICAL

    def test_high_gt_low(self):
        assert Severity.HIGH > Severity.LOW

    def test_equal_severity(self):
        assert Severity.MEDIUM == Severity.MEDIUM
        assert not (Severity.MEDIUM < Severity.MEDIUM)
        assert not (Severity.MEDIUM > Severity.MEDIUM)

    def test_sort_mixed_list(self):
        findings = [Severity.CRITICAL, Severity.INFO, Severity.HIGH, Severity.LOW, Severity.MEDIUM]
        assert sorted(findings) == [
            Severity.INFO,
            Severity.LOW,
            Severity.MEDIUM,
            Severity.HIGH,
            Severity.CRITICAL,
        ]

    def test_lt_against_non_severity_returns_not_implemented(self):
        result = Severity.HIGH.__lt__("high")
        assert result is NotImplemented

    def test_severity_is_string_subclass(self):
        assert Severity.HIGH == "high"
        assert isinstance(Severity.CRITICAL, str)


class TestFinding:
    def _make(self, **overrides) -> Finding:
        defaults = dict(
            rule_id="TEST-001",
            severity=Severity.HIGH,
            tool_name="my_tool",
            location="inputSchema.properties.cmd",
            message="Dangerous command parameter",
            evidence="cmd",
            remediation="Restrict allowed commands via enum.",
        )
        return Finding(**{**defaults, **overrides})

    def test_fields_accessible(self):
        f = self._make()
        assert f.rule_id == "TEST-001"
        assert f.severity == Severity.HIGH
        assert f.tool_name == "my_tool"
        assert f.location == "inputSchema.properties.cmd"
        assert f.message == "Dangerous command parameter"
        assert f.evidence == "cmd"
        assert f.remediation == "Restrict allowed commands via enum."

    def test_equality_same_fields(self):
        a = self._make()
        b = self._make()
        assert a == b

    def test_inequality_different_field(self):
        a = self._make(severity=Severity.LOW)
        b = self._make(severity=Severity.HIGH)
        assert a != b

    def test_severity_field_accepts_enum(self):
        f = self._make(severity=Severity.CRITICAL)
        assert f.severity is Severity.CRITICAL

    def test_sort_findings_by_severity(self):
        high = self._make(severity=Severity.HIGH)
        low = self._make(severity=Severity.LOW)
        critical = self._make(severity=Severity.CRITICAL)
        result = sorted([critical, high, low], key=lambda f: f.severity)
        assert [f.severity for f in result] == [Severity.LOW, Severity.HIGH, Severity.CRITICAL]
