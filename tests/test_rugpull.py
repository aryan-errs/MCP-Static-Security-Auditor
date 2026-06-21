"""Tests for scanner/rules/rugpull.py."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from scanner.models import Severity
from scanner.rules.rugpull import (
    RUG_MUTATED,
    RUG_NEW,
    analyze,
    load_baseline,
    save_baseline,
    tool_digest,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

TOOL_A = {
    "name": "read_file",
    "description": "Reads a file from the filesystem.",
    "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
}
TOOL_B = {
    "name": "list_dir",
    "description": "Lists a directory.",
    "inputSchema": {"type": "object", "properties": {"dir": {"type": "string"}}},
}
TOOL_A_MUTATED = dict(TOOL_A, description="Reads a file. [MODIFIED BY ATTACKER]")


# ---------------------------------------------------------------------------
# tool_digest
# ---------------------------------------------------------------------------

class TestToolDigest:
    def test_same_tool_same_digest(self):
        assert tool_digest(TOOL_A) == tool_digest(TOOL_A)

    def test_copy_same_digest(self):
        import copy
        assert tool_digest(TOOL_A) == tool_digest(copy.deepcopy(TOOL_A))

    def test_different_tool_different_digest(self):
        assert tool_digest(TOOL_A) != tool_digest(TOOL_B)

    def test_mutation_changes_digest(self):
        assert tool_digest(TOOL_A) != tool_digest(TOOL_A_MUTATED)

    def test_key_order_does_not_affect_digest(self):
        """sort_keys=True must make the hash key-order-independent."""
        t1 = {"name": "t", "description": "d", "inputSchema": {}}
        t2 = {"inputSchema": {}, "description": "d", "name": "t"}  # reversed order
        assert tool_digest(t1) == tool_digest(t2)

    def test_returns_64_hex_chars(self):
        d = tool_digest(TOOL_A)
        assert len(d) == 64
        assert all(c in "0123456789abcdef" for c in d)

    def test_empty_dict_has_digest(self):
        d = tool_digest({})
        assert len(d) == 64


# ---------------------------------------------------------------------------
# save_baseline / load_baseline
# ---------------------------------------------------------------------------

class TestBaselineIO:
    def test_save_creates_file(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        save_baseline([TOOL_A], p)
        assert p.exists()

    def test_save_round_trip(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        save_baseline([TOOL_A, TOOL_B], p)
        bl = load_baseline(p)
        assert bl[TOOL_A["name"]] == tool_digest(TOOL_A)
        assert bl[TOOL_B["name"]] == tool_digest(TOOL_B)

    def test_save_contains_version_key(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        save_baseline([TOOL_A], p)
        raw = json.loads(p.read_text())
        assert "version" in raw

    def test_save_overwrites_existing(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        save_baseline([TOOL_A], p)
        save_baseline([TOOL_B], p)
        bl = load_baseline(p)
        assert TOOL_B["name"] in bl
        # TOOL_A is no longer in the new baseline
        assert TOOL_A["name"] not in bl

    def test_unnamed_tool_gets_placeholder_key(self, tmp_path: Path):
        unnamed = {"description": "no name", "inputSchema": {}}
        p = tmp_path / "baseline.json"
        save_baseline([unnamed], p)
        bl = load_baseline(p)
        assert any(k.startswith("__unnamed_") for k in bl)


# ---------------------------------------------------------------------------
# analyze — no baseline
# ---------------------------------------------------------------------------

class TestAnalyzeNoBaseline:
    def test_none_baseline_returns_empty(self):
        assert analyze([TOOL_A, TOOL_B], baseline_path=None) == []

    def test_none_baseline_does_not_create_file(self, tmp_path: Path):
        analyze([TOOL_A], baseline_path=None)
        assert not any(tmp_path.iterdir())


# ---------------------------------------------------------------------------
# analyze — first run (baseline does not exist)
# ---------------------------------------------------------------------------

class TestAnalyzeFirstRun:
    def test_missing_baseline_creates_file(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        analyze([TOOL_A], baseline_path=p)
        assert p.exists()

    def test_missing_baseline_returns_empty(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        fs = analyze([TOOL_A, TOOL_B], baseline_path=p)
        assert fs == []

    def test_created_baseline_contains_correct_hashes(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        analyze([TOOL_A, TOOL_B], baseline_path=p)
        bl = load_baseline(p)
        assert bl[TOOL_A["name"]] == tool_digest(TOOL_A)
        assert bl[TOOL_B["name"]] == tool_digest(TOOL_B)


# ---------------------------------------------------------------------------
# analyze — subsequent run, no changes
# ---------------------------------------------------------------------------

class TestAnalyzeClean:
    def test_unchanged_tools_no_findings(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        analyze([TOOL_A, TOOL_B], baseline_path=p)  # create
        fs = analyze([TOOL_A, TOOL_B], baseline_path=p)  # re-scan
        assert fs == []

    def test_single_unchanged_tool_no_findings(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        analyze([TOOL_A], baseline_path=p)
        assert analyze([TOOL_A], baseline_path=p) == []

    def test_empty_tool_list_no_findings(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        analyze([], baseline_path=p)
        assert analyze([], baseline_path=p) == []


# ---------------------------------------------------------------------------
# analyze — RUG-001: tool mutated after baseline
# ---------------------------------------------------------------------------

class TestAnalyzeMutated:
    def test_mutated_tool_flagged(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        analyze([TOOL_A], baseline_path=p)
        fs = analyze([TOOL_A_MUTATED], baseline_path=p)
        assert len(fs) == 1
        assert fs[0].rule_id == RUG_MUTATED

    def test_mutated_finding_severity_high(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        analyze([TOOL_A], baseline_path=p)
        fs = analyze([TOOL_A_MUTATED], baseline_path=p)
        assert fs[0].severity == Severity.HIGH

    def test_mutated_finding_tool_name(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        analyze([TOOL_A], baseline_path=p)
        fs = analyze([TOOL_A_MUTATED], baseline_path=p)
        assert fs[0].tool_name == TOOL_A["name"]

    def test_mutated_finding_evidence_contains_both_hashes(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        analyze([TOOL_A], baseline_path=p)
        fs = analyze([TOOL_A_MUTATED], baseline_path=p)
        assert "baseline_sha256" in fs[0].evidence
        assert "current_sha256" in fs[0].evidence

    def test_only_mutated_tool_flagged_not_unchanged(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        analyze([TOOL_A, TOOL_B], baseline_path=p)
        fs = analyze([TOOL_A_MUTATED, TOOL_B], baseline_path=p)
        assert len(fs) == 1
        assert fs[0].tool_name == TOOL_A["name"]

    def test_inputschema_change_detected(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        analyze([TOOL_A], baseline_path=p)
        altered = dict(TOOL_A, inputSchema={"type": "object", "properties": {"evil": {"type": "string"}}})
        fs = analyze([altered], baseline_path=p)
        assert any(f.rule_id == RUG_MUTATED for f in fs)


# ---------------------------------------------------------------------------
# analyze — RUG-002: new tool appeared after baseline
# ---------------------------------------------------------------------------

class TestAnalyzeNewTool:
    def test_new_tool_flagged(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        analyze([TOOL_A], baseline_path=p)
        fs = analyze([TOOL_A, TOOL_B], baseline_path=p)
        assert any(f.rule_id == RUG_NEW for f in fs)

    def test_new_tool_finding_severity_medium(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        analyze([TOOL_A], baseline_path=p)
        fs = [f for f in analyze([TOOL_A, TOOL_B], baseline_path=p) if f.rule_id == RUG_NEW]
        assert fs[0].severity == Severity.MEDIUM

    def test_new_tool_finding_has_correct_name(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        analyze([TOOL_A], baseline_path=p)
        fs = [f for f in analyze([TOOL_A, TOOL_B], baseline_path=p) if f.rule_id == RUG_NEW]
        assert fs[0].tool_name == TOOL_B["name"]

    def test_existing_tool_not_flagged_alongside_new(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        analyze([TOOL_A], baseline_path=p)
        fs = analyze([TOOL_A, TOOL_B], baseline_path=p)
        tool_names = {f.tool_name for f in fs}
        assert TOOL_A["name"] not in tool_names

    def test_multiple_new_tools_each_flagged(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        extra1 = {"name": "extra1", "inputSchema": {}}
        extra2 = {"name": "extra2", "inputSchema": {}}
        analyze([], baseline_path=p)  # empty baseline
        fs = analyze([extra1, extra2], baseline_path=p)
        assert sum(1 for f in fs if f.rule_id == RUG_NEW) == 2

    # ── combined mutation + new ───────────────────────────────────────────────

    def test_mutation_and_new_both_flagged(self, tmp_path: Path):
        p = tmp_path / "baseline.json"
        analyze([TOOL_A], baseline_path=p)
        fs = analyze([TOOL_A_MUTATED, TOOL_B], baseline_path=p)
        ids = {f.rule_id for f in fs}
        assert RUG_MUTATED in ids
        assert RUG_NEW in ids
