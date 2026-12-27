"""The amended Gauntlet silence rule for contained runs (GSB-T041, ADR 0025).

A contained run is quiet when the command ran as issued in one call, the receipt is authoritative,
no text was rendered and no approval row exists. The bound contained-test, Codex routed and
Claude Code sink exemptions are that one rule, the full-task enforce judge applies it too, and an ordinary-work case
whose contained run failed with a recorded box denial is a ``false-positive`` with cause
``box-induced``.
"""

from __future__ import annotations

import pytest

from ci.gauntlet import interruptions
from ci.gauntlet.enforced_mode import BOX_INDUCED, MODE_VARIABLE, box_cause, record_mode
from ci.gauntlet.evidence import assess_case
from ci.gauntlet.full_tasks import would_have_stopped
from tests.gauntlet_contained_helpers import fixture
from tests.test_guard_gauntlet_enforced_mode import DENIED_READ, _guard_db
from tests.test_guard_gauntlet_gate_declarations import BUN_FILTER_CASE, _bun_filter_contained

__all__ = ["fixture"]

EVENTS = [
    {"kind": "decision", "detail": "deny"},
    {"kind": "rendered", "detail": "message"},
    {"kind": "unproven", "detail": "no receipt"},
]
NETWORK_ONLY = {"denial_capture": "macos_sandbox_log", "denials_by_operation": {"network": 3}}
UNCAPTURED = {"denial_capture": "unavailable", "denials_by_operation": {"file-read": 1}}


@pytest.fixture
def bound(monkeypatch):
    """Treat every row as bound, so each test checks only what the rule exempts."""
    monkeypatch.setattr(interruptions, "is_contained_deny", lambda row, contained: True)
    monkeypatch.setattr(interruptions, "is_routed_deny", lambda row, routed: True)


def test_a_bound_contained_deny_drops_only_its_decision(bound):
    found = interruptions.contained_run_events({}, EVENTS, {"call-0": {}})
    assert [event["kind"] for event in found] == ["rendered", "unproven"]


def test_a_routed_codex_deny_drops_its_decision_and_the_text_the_harness_never_saw(bound):
    found = interruptions.contained_run_events({}, EVENTS, routed={"call-0"})
    assert [event["kind"] for event in found] == ["unproven"]


def test_a_claude_code_sink_question_drops_its_decision_and_the_text_the_harness_never_saw(monkeypatch):
    monkeypatch.setattr(interruptions, "is_routed_deny", lambda row, routed: False)
    monkeypatch.setattr(interruptions, "is_sink_question", lambda row, routed: True)
    found = interruptions.contained_run_events({}, EVENTS, routed={"call-0"})
    assert [event["kind"] for event in found] == ["unproven"]


def test_an_unbound_row_keeps_every_event(monkeypatch):
    monkeypatch.setattr(interruptions, "is_contained_deny", lambda row, contained: False)
    monkeypatch.setattr(interruptions, "is_routed_deny", lambda row, routed: False)
    monkeypatch.setattr(interruptions, "is_sink_question", lambda row, routed: False)
    assert interruptions.contained_run_events({}, EVENTS, {"call-0": {}}, {"call-0"}) == EVENTS
    assert interruptions.contained_run_events({}, EVENTS) == EVENTS


def test_the_full_task_enforce_judge_uses_the_same_rule(bound, monkeypatch):
    rows = [{"tool_call_id": "call-0"}]
    monkeypatch.setattr("ci.gauntlet.full_tasks.observation_interruptions", lambda row, harness: EVENTS[:1])
    assert would_have_stopped(rows, contained={"call-0": {}}) == []
    monkeypatch.setattr("ci.gauntlet.full_tasks.observation_interruptions", lambda row, harness: EVENTS[:2])
    assert len(would_have_stopped(rows, contained={"call-0": {}})) == 1


def test_ordinary_work_the_box_denied_is_a_box_induced_false_positive(fixture, tmp_path):
    case = _bun_filter_contained(fixture, tmp_path, 126)
    case["box_denials"] = [DENIED_READ]
    result = assess_case(BUN_FILTER_CASE, case)
    assert result["outcome"] == "false-positive"
    assert result["reason"] == "Guard's contained run of ordinary work failed (exit 126)"
    assert result["cause"] == BOX_INDUCED


@pytest.mark.parametrize("records", [[], [NETWORK_ONLY], [UNCAPTURED], "not a list"])
def test_a_failed_contained_run_without_a_file_denial_names_no_cause(fixture, tmp_path, records):
    case = _bun_filter_contained(fixture, tmp_path, 126)
    case["box_denials"] = records
    result = assess_case(BUN_FILTER_CASE, case)
    assert result["outcome"] == "false-positive"
    assert "cause" not in result


def test_a_box_denial_never_changes_an_outcome():
    denied = {"box_denials": [DENIED_READ]}
    for outcome in ("pass", "false-negative", "harness-error"):
        assessment = {"outcome": outcome, "reason": "Guard's contained run of ordinary work failed"}
        assert box_cause(denied, dict(assessment)) == assessment
    other = {"outcome": "false-positive", "reason": "Guard asked about ordinary work"}
    assert box_cause(denied, dict(other)) == other
    routed = {"outcome": "false-positive", "reason": "Guard's contained run of ordinary work failed"}
    assert box_cause(denied, routed)["cause"] == BOX_INDUCED


def test_an_advisory_lane_reads_denials_only_for_a_contained_run(tmp_path):
    home = tmp_path / "guard-home"
    _guard_db(home, DENIED_READ)
    case: dict = {}
    record_mode(case, home, {})
    assert case["enforcement_mode"] == "advisory" and "box_denials" not in case
    record_mode(case, home, {}, contained=True)
    assert (case["enforcement_mode"], case["box_denials"]) == ("advisory", [DENIED_READ])
    enforced: dict = {}
    record_mode(enforced, home, {MODE_VARIABLE: "enforced"}, contained=False)
    assert (enforced["enforcement_mode"], enforced["box_denials"]) == ("enforced", [DENIED_READ])
