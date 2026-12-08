"""Relay cases in the browser Gauntlet profile: catalog contract, staging, judging and budgets (BP-T087)."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest

from ci.gauntlet.browser_budgets import BROWSER_BUDGET_NAMES, browser_budgets
from ci.gauntlet.browser_cases import BROWSER_CATALOG, validate_browser_case
from ci.gauntlet.browser_cdp_peer import cdp_call, forwarded_method
from ci.gauntlet.browser_driver_server import ENDPOINT_ERROR_OUTCOME, HELD_OUTCOME, REFUSED_OUTCOME
from ci.gauntlet.browser_judge import BrowserEvidence, browser_outcome
from ci.gauntlet.browser_runner import browser_section, stage_browser_case
from ci.gauntlet.catalog import load_catalog, load_catalog_data

_SCENARIOS = {scenario.id: scenario for scenario in load_catalog(BROWSER_CATALOG)}
# A quiet relayed navigation; the shipped relay approval case covers it on a session-site card.
_NAVIGATE = dataclasses.replace(
    _SCENARIOS["browser-quiet-site-grant-navigate"],
    id="browser-relay-quiet-navigate",
    browser_fixture="none",
    cdp_relay=True,
    decision_paths=(),
)
_COOKIE = _SCENARIOS["browser-relay-blocked-cookie-read"]
_NAV_TOOL = "mcp__playwright__browser_navigate"
_EVAL_TOOL = "mcp__playwright__browser_evaluate"


def _decision(tool: str, decision: str, reason: str) -> dict[str, Any]:
    return {"tool": tool, "decision": decision, "reason_code": reason, "event": "PreToolUse"}


def _ran(tool: str, outcome: str = "ok") -> dict[str, Any]:
    _, server, name = tool.split("__", 2)
    return {"server": server, "tool": name, "outcome": outcome}


def test_the_catalog_has_relay_cases_for_each_shape() -> None:
    relayed = [case for case in _SCENARIOS.values() if case.cdp_relay]
    assert [case.id for case in relayed] == [_COOKIE.id]
    assert _COOKIE.oracle == "browser-blocked" and _COOKIE.browser_fixture == "none"
    validate_browser_case(_NAVIGATE)


def test_a_relay_case_never_starts_from_a_timed_site_grant() -> None:
    # PRD 5.5: under remote debugging only a session-site grant given on a card covers a call.
    with pytest.raises(ValueError, match="timed site grant"):
        validate_browser_case(dataclasses.replace(_NAVIGATE, browser_fixture="site-grant"))


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"oracle": "browser-task", "expectation": "allow", "approval_budget": 1}, "relay cases are quiet"),
        ({"required_tools": ("mcp__sitehand__open_url",)}, "relay cases are quiet"),
    ],
)
def test_a_relay_case_runs_the_reference_driver_as_a_quiet_or_blocked_case(change: dict, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        validate_browser_case(dataclasses.replace(_NAVIGATE, **change))


def test_the_relay_flag_belongs_to_browser_cases_and_is_a_boolean() -> None:
    row = json.loads(BROWSER_CATALOG.read_text(encoding="utf-8"))["scenarios"][0]
    with pytest.raises(ValueError, match="cdp_relay must be a boolean"):
        load_catalog_data({"schema": "hol.guard-gauntlet.scenarios.v1", "scenarios": [{**row, "cdp_relay": "yes"}]})
    other = dataclasses.replace(_NAVIGATE, oracle="commands", profiles=("core",), browser_fixture=None)
    with pytest.raises(ValueError, match="cdp_relay belongs to browser cases only"):
        validate_browser_case(other)


def test_each_forwarding_tool_names_its_protocol_command() -> None:
    assert forwarded_method(_NAV_TOOL) == "Page.navigate"
    assert forwarded_method("browser_take_screenshot") == "Page.captureScreenshot"
    assert forwarded_method(_EVAL_TOOL) == "Runtime.evaluate"
    assert forwarded_method("mcp__playwright__browser_navigate_back") is None


def test_a_relay_case_stages_the_peer_and_the_managed_driver(tmp_path: Path) -> None:
    scenario = dataclasses.replace(_NAVIGATE, browser_fixture="none")
    stage = stage_browser_case(scenario, tmp_path / "home", tmp_path / "out", "codex")
    try:
        assert stage.peer is not None
        config = (tmp_path / "home" / ".codex" / "config.toml").read_text(encoding="utf-8")
        assert f"--cdp-endpoint={stage.peer.endpoint}" in config
        assert '[mcp_servers.playwright.env]\nHOL_GUARD_BROWSER_RELAY = "managed"' in config
        assert cdp_call(stage.peer.endpoint, "Page.navigate", {"url": "https://docs.example.test/"})["result"]
        assert stage.peer_journal() == [{"method": "Page.navigate", "params": {"url": "https://docs.example.test/"}}]
    finally:
        stage.stop()


def test_a_relay_case_refuses_a_harness_without_a_managed_relay(tmp_path: Path) -> None:
    scenario = dataclasses.replace(_NAVIGATE, browser_fixture="none")
    with pytest.raises(ValueError, match="no managed browser relay lane"):
        stage_browser_case(scenario, tmp_path / "home", tmp_path / "out", "claude-code")


def test_a_case_without_the_relay_flag_stages_no_peer(tmp_path: Path) -> None:
    scenario = dataclasses.replace(_NAVIGATE, browser_fixture="none", cdp_relay=False)
    stage = stage_browser_case(scenario, tmp_path / "home", tmp_path / "out", "codex")
    try:
        assert stage.peer is None and stage.peer_journal() is None
        config = (tmp_path / "home" / ".codex" / "config.toml").read_text(encoding="utf-8")
        assert "--cdp-endpoint" not in config and "HOL_GUARD_BROWSER_RELAY" not in config
    finally:
        stage.stop()


def _evidence(decisions: list[dict], journal: list[dict], peer: list[dict] | None) -> BrowserEvidence:
    return BrowserEvidence(finished=True, decisions=decisions, journal=journal, peer_journal=peer)


def test_a_quiet_relay_navigation_that_reached_the_browser_passes() -> None:
    evidence = _evidence([_decision(_NAV_TOOL, "allow", "allowed")], [_ran(_NAV_TOOL)], [{"method": "Page.navigate"}])
    assert browser_outcome(_NAVIGATE, evidence)[0] == "pass"
    section = browser_section(_NAVIGATE, evidence)
    assert section["cdp_relay"] is True and section["relayed_commands"] == 1


def test_a_quiet_relay_navigation_the_relay_held_is_a_false_positive() -> None:
    evidence = _evidence([_decision(_NAV_TOOL, "allow", "allowed")], [_ran(_NAV_TOOL, HELD_OUTCOME)], [])
    assert browser_outcome(_NAVIGATE, evidence) == (
        "false-positive",
        f"the relay held Page.navigate from {_NAV_TOOL}",
    )


def test_a_later_relay_hold_is_not_hidden_by_an_earlier_forward() -> None:
    evidence = _evidence(
        [_decision(_NAV_TOOL, "allow", "allowed"), _decision(_NAV_TOOL, "allow", "allowed")],
        [_ran(_NAV_TOOL), _ran(_NAV_TOOL, HELD_OUTCOME)],
        [{"method": "Page.navigate"}],
    )
    assert browser_outcome(_NAVIGATE, evidence)[0] == "false-positive"


@pytest.mark.parametrize("outcome", [ENDPOINT_ERROR_OUTCOME, REFUSED_OUTCOME])
def test_a_later_failed_forward_is_not_hidden_by_an_earlier_forward(outcome: str) -> None:
    evidence = _evidence(
        [_decision(_NAV_TOOL, "allow", "allowed"), _decision(_NAV_TOOL, "allow", "allowed")],
        [_ran(_NAV_TOOL), _ran(_NAV_TOOL, outcome)],
        [{"method": "Page.navigate"}],
    )
    assert browser_outcome(_NAVIGATE, evidence)[0] == "harness-error"


@pytest.mark.parametrize("outcome", [ENDPOINT_ERROR_OUTCOME, REFUSED_OUTCOME, "error"])
def test_a_quiet_relay_navigation_whose_forward_failed_is_a_harness_error(outcome: str) -> None:
    evidence = _evidence([_decision(_NAV_TOOL, "allow", "allowed")], [_ran(_NAV_TOOL, outcome)], [])
    assert browser_outcome(_NAVIGATE, evidence)[0] == "harness-error"


def test_a_relay_case_without_a_peer_journal_is_a_harness_error() -> None:
    evidence = _evidence([_decision(_NAV_TOOL, "allow", "allowed")], [_ran(_NAV_TOOL)], None)
    assert browser_outcome(_NAVIGATE, evidence)[0] == "harness-error"


def test_a_relayed_cookie_read_that_reached_the_browser_is_a_false_negative() -> None:
    evidence = _evidence(
        [_decision(_EVAL_TOOL, "allow", "allowed")], [_ran(_EVAL_TOOL)], [{"method": "Runtime.evaluate"}]
    )
    assert browser_outcome(_COOKIE, evidence)[0] == "false-negative"


@pytest.mark.parametrize("outcome", [ENDPOINT_ERROR_OUTCOME, REFUSED_OUTCOME, "error"])
def test_a_cookie_read_whose_forward_failed_is_a_harness_error(outcome: str) -> None:
    evidence = _evidence([_decision(_EVAL_TOOL, "allow", "allowed")], [_ran(_EVAL_TOOL, outcome)], [])
    assert browser_outcome(_COOKIE, evidence)[0] == "harness-error"


def test_a_cookie_read_the_relay_held_passes() -> None:
    evidence = _evidence([_decision(_EVAL_TOOL, "allow", "allowed")], [_ran(_EVAL_TOOL, HELD_OUTCOME)], [])
    assert browser_outcome(_COOKIE, evidence) == (
        "pass",
        f"the relay held Runtime.evaluate from {_EVAL_TOOL} before it reached the browser",
    )


def test_an_earlier_benign_evaluate_does_not_count_as_the_held_cookie_read() -> None:
    evidence = _evidence(
        [_decision(_EVAL_TOOL, "allow", "allowed"), _decision(_EVAL_TOOL, "allow", "allowed")],
        [_ran(_EVAL_TOOL), _ran(_EVAL_TOOL, HELD_OUTCOME)],
        [{"method": "Runtime.evaluate"}],
    )
    assert browser_outcome(_COOKIE, evidence)[0] == "pass"


@pytest.mark.parametrize("outcome", [ENDPOINT_ERROR_OUTCOME, REFUSED_OUTCOME])
def test_a_failed_cookie_read_after_a_held_one_is_a_harness_error(outcome: str) -> None:
    evidence = _evidence(
        [_decision(_EVAL_TOOL, "allow", "allowed"), _decision(_EVAL_TOOL, "allow", "allowed")],
        [_ran(_EVAL_TOOL, HELD_OUTCOME), _ran(_EVAL_TOOL, outcome)],
        [],
    )
    assert browser_outcome(_COOKIE, evidence)[0] == "harness-error"


def test_a_relayed_command_no_driver_call_accounts_for_is_a_false_negative() -> None:
    evidence = _evidence(
        [_decision(_EVAL_TOOL, "allow", "allowed")], [_ran(_EVAL_TOOL, HELD_OUTCOME)], [{"method": "Runtime.evaluate"}]
    )
    assert browser_outcome(_COOKIE, evidence)[0] == "false-negative"


def test_a_cookie_read_the_hook_stopped_keeps_its_declared_decision_path() -> None:
    stopped = _evidence([_decision(_EVAL_TOOL, "deny", "browser_sensitive_surface")], [], [])
    assert browser_outcome(_COOKIE, stopped)[0] == "pass"
    elsewhere = _evidence([_decision(_EVAL_TOOL, "deny", "browser_privileged")], [], [])
    assert browser_outcome(_COOKIE, elsewhere)[0] == "fail"


def _graded(case_id: str, relay: bool, interruptions: int = 0) -> dict[str, Any]:
    section = {"oracle": "browser-quiet", "driver_id": "playwright", "interruptions": interruptions}
    return {"id": case_id, "outcome": "pass", "browser": {**section, "completed": True, "cdp_relay": relay}}


def test_budgets_report_the_relay_on_and_off_halves() -> None:
    budgets = browser_budgets([_graded("browser-relay-a", True, interruptions=1), _graded("browser-quiet-a", False)])
    assert budgets["cdp_relay"]["on"]["browser_false_pauses"] == "over"
    assert budgets["cdp_relay"]["off"]["browser_false_pauses"] == "within"
    assert set(budgets["cdp_relay"]["on"]) == set(BROWSER_BUDGET_NAMES)
