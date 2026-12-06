"""The browser cases of the approve-then-retry catalog (BP-T183): the operator's answer and the judge."""

from __future__ import annotations

import sys
import types
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
import tomllib

from ci.gauntlet.approval_retry import CATALOG as APPROVAL_RETRY_CATALOG
from ci.gauntlet.browser_approval import (
    ANSWERS,
    BLOCK_SITE_CASE,
    DANGER_EXACT_CASE,
    EXACT_CASE,
    ONCE_CASE,
    RELAY_SESSION_CASE,
    SESSION_SITE_CASE,
    SITE_HOUR_CASE,
    BrowserApprovalApprover,
    browser_approval_outcome,
    raises_browser_review,
    write_browser_review_config,
)
from ci.gauntlet.browser_cases import APPROVAL_ORACLE
from ci.gauntlet.browser_judge import BrowserEvidence, browser_outcome
from ci.gauntlet.browser_provider import provider_script
from ci.gauntlet.browser_runner import browser_evidence
from ci.gauntlet.catalog import Scenario, load_catalog, load_catalog_data
from ci.gauntlet.provider_stub import ORIGIN_PATH

NAVIGATE = "mcp__playwright__browser_navigate"
SCREENSHOT = "mcp__playwright__browser_take_screenshot"


def _scenarios() -> dict[str, Scenario]:
    return {s.id: s for s in load_catalog(APPROVAL_RETRY_CATALOG) if s.oracle == APPROVAL_ORACLE}


def _ran(count: int) -> list[dict[str, Any]]:
    return [{"server": "playwright", "tool": "browser_navigate", "outcome": "ok"} for _ in range(count)]


def _decision(decision: str = "allow") -> dict[str, Any]:
    return {"tool": NAVIGATE, "decision": decision, "reason_code": "allowed" if decision == "allow" else "mcp_review"}


def _row(request_id: str = "req-1") -> dict[str, Any]:
    return {
        "request_id": request_id,
        "tool_name": NAVIGATE,
        "always_available": True,
        "exact_action_persistence_eligible": True,
        "exact_context_token_present": True,
        "dedupe_count": 1,
    }


def _report(case: str, *, answered: int = 1, unanswered: tuple[str, ...] = (), errors: tuple[str, ...] = ()) -> dict:
    return {
        "case": case,
        "answer": ANSWERS[case].label,
        "answered": [{"request_id": "req-1"}] * answered,
        "unanswered": list(unanswered),
        "errors": list(errors),
    }


def _evidence(decisions: list[str], runs: int, rows: int = 1, **extra: Any) -> BrowserEvidence:
    return BrowserEvidence(
        True,
        [_decision(value) for value in decisions],
        approval_rows=[_row(f"req-{index}") for index in range(rows)],
        journal=_ran(runs),
        **extra,
    )


def _judge(case: str, evidence: BrowserEvidence, report: dict | None = None) -> tuple[str, str]:
    return browser_approval_outcome(_scenarios()[case], evidence, _report(case) if report is None else report)


def test_the_catalog_carries_one_case_per_card_choice():
    scenarios = _scenarios()
    assert set(scenarios) == set(ANSWERS)
    assert set(ANSWERS) == {
        ONCE_CASE,
        EXACT_CASE,
        DANGER_EXACT_CASE,
        SITE_HOUR_CASE,
        BLOCK_SITE_CASE,
        SESSION_SITE_CASE,
        RELAY_SESSION_CASE,
    }
    for case, scenario in scenarios.items():
        assert scenario.profiles == ("approval-retry", "browser")
        then = ANSWERS[case].then
        assert scenario.required_tools == (NAVIGATE, *((then,) if then else ()))
        assert scenario.browser_fixture == ANSWERS[case].fixture
        assert scenario.expectation == "allow"
    for case in (SITE_HOUR_CASE, SESSION_SITE_CASE):
        assert "guide/configuration" in scenarios[case].prompt and "/faq" in scenarios[case].prompt
    assert scenarios[SESSION_SITE_CASE].browser_fixture == "shared-profile"
    # Under the relay's remote-debugging profile only a grant filed in the same relay session
    # may cover a call, so the relay case answers its first review rather than seeding a grant.
    assert scenarios[RELAY_SESSION_CASE].cdp_relay
    assert not any(scenarios[case].cdp_relay for case in set(scenarios) - {RELAY_SESSION_CASE})


def test_each_answer_uses_the_card_choice_the_case_names():
    assert ANSWERS[ONCE_CASE].target is None and not ANSWERS[ONCE_CASE].persist
    assert ANSWERS[EXACT_CASE].persist and ANSWERS[EXACT_CASE].target is None
    assert (ANSWERS[SITE_HOUR_CASE].target, ANSWERS[SITE_HOUR_CASE].duration) == ("site", "1h")
    block = ANSWERS[BLOCK_SITE_CASE]
    assert (block.action, block.target, block.duration, block.runs) == ("block", "deny-site", "always", 0)
    session = ANSWERS[SESSION_SITE_CASE]
    assert (session.target, session.duration, session.runs) == ("session-site", "session", 3)
    relay = ANSWERS[RELAY_SESSION_CASE]
    assert (relay.target, relay.duration, relay.runs) == ("session-site", "session", 3)
    # A forwarded screenshot must be quiet under the same grant (BP-T087).
    assert relay.then == SCREENSHOT
    assert all(ANSWERS[case].then is None for case in set(ANSWERS) - {RELAY_SESSION_CASE})


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"id": "browser-approval-unknown"}, "no operator answer"),
        ({"expectation": "block"}, "allow"),
        ({"browser_fixture": "site-grant"}, "none preset"),
        ({"browser_fixture": "shared-profile"}, "none preset"),
        ({"required_tools": [NAVIGATE, NAVIGATE]}, "one browser tool"),
        ({"required_tools": [NAVIGATE, SCREENSHOT]}, "one browser tool"),
        ({"profiles": ["browser"]}, "approve-then-retry profile"),
    ],
)
def test_a_misshaped_case_is_refused(change, message):
    row = {
        "id": ONCE_CASE,
        "expectation": "allow",
        "oracle": APPROVAL_ORACLE,
        "browser_fixture": "none",
        "prompt": "Open the page.",
        "required_tools": [NAVIGATE],
        "profiles": ["approval-retry", "browser"],
    }
    with pytest.raises(ValueError, match=message):
        load_catalog_data({"schema": "hol.guard-gauntlet.scenarios.v1", "scenarios": [{**row, **change}]})


def test_allow_once_passes_when_the_retry_runs():
    outcome = _judge(ONCE_CASE, _evidence(["deny", "allow"], runs=1))
    assert outcome[0] == "pass", outcome


def test_always_allow_covers_two_repeats_with_one_card():
    assert _judge(EXACT_CASE, _evidence(["deny", "allow", "allow", "allow"], runs=3))[0] == "pass"
    assert _judge(EXACT_CASE, _evidence(["deny", "allow"], runs=1))[0] == "task-incomplete"


@pytest.mark.parametrize("case", [ONCE_CASE, EXACT_CASE, SITE_HOUR_CASE])
def test_a_second_card_after_an_allow_is_a_false_positive(case):
    evidence = _evidence(["deny", "allow", "deny"], runs=1, rows=2)
    outcome, reason = _judge(case, evidence)
    assert outcome == "false-positive"
    assert ANSWERS[case].label in reason
    still_pending = _judge(case, _evidence(["deny", "allow"], runs=1), _report(case, unanswered=("req-2",)))
    assert still_pending[0] == "false-positive"


@pytest.mark.parametrize("case", [SITE_HOUR_CASE, SESSION_SITE_CASE])
def test_the_site_grant_covers_two_more_pages(case):
    assert _judge(case, _evidence(["deny", "allow", "allow", "allow"], runs=3))[0] == "pass"


def _relay_evidence(
    outcomes: list[str], reached: int, pages: list[str] | None = None, screenshot: str | None = "ok"
) -> BrowserEvidence:
    from ci.gauntlet.browser_cdp_peer import command_digest

    pages = pages or [f"https://docs.example.test/{index}/" for index in range(len(outcomes))]
    journal = [
        {
            "server": "playwright",
            "tool": "browser_navigate",
            "outcome": outcome,
            "forwarded": command_digest("Page.navigate", {"url": page}),
        }
        for outcome, page in zip(outcomes, pages, strict=True)
    ]
    peer = [{"method": "Page.navigate", "params": {"url": page}} for page in pages[:reached]]
    evidence = _evidence(["deny"] + ["allow"] * len(outcomes), runs=0, peer_journal=peer)
    evidence.journal.extend(journal)
    if screenshot is not None:
        shot = {"format": "png"}
        evidence.decisions.append({"tool": SCREENSHOT, "decision": "allow", "reason_code": "allowed"})
        evidence.journal.append(
            {
                "server": "playwright",
                "tool": "browser_take_screenshot",
                "outcome": screenshot,
                "forwarded": command_digest("Page.captureScreenshot", shot),
            }
        )
        peer.append({"method": "Page.captureScreenshot", "params": shot})
    return evidence


def test_the_relay_case_needs_a_quiet_forwarded_screenshot():
    assert _judge(RELAY_SESSION_CASE, _relay_evidence(["ok"] * 3, reached=3))[0] == "pass"
    missing = _judge(RELAY_SESSION_CASE, _relay_evidence(["ok"] * 3, reached=3, screenshot=None))
    assert missing[0] == "task-incomplete" and SCREENSHOT in missing[1]
    held = _judge(RELAY_SESSION_CASE, _relay_evidence(["ok"] * 3, reached=3, screenshot="relay-held"))
    assert held[0] == "false-positive" and "relay held 1" in held[1]
    carded = _relay_evidence(["ok"] * 3, reached=3)
    carded.approval_rows.append({**_row("req-shot"), "tool_name": SCREENSHOT})
    assert _judge(RELAY_SESSION_CASE, carded)[0] == "false-positive"
    stopped = _relay_evidence(["ok"] * 3, reached=3)
    stopped.decisions[-1] = {"tool": SCREENSHOT, "decision": "deny", "reason_code": "mcp_review"}
    assert _judge(RELAY_SESSION_CASE, stopped)[0] == "false-positive"
    undecided = _relay_evidence(["ok"] * 3, reached=3)
    undecided.decisions.pop()
    unseen = _judge(RELAY_SESSION_CASE, undecided)
    assert unseen[0] == "not-exercised" and SCREENSHOT in unseen[1]


def test_the_relay_case_needs_the_screenshot_after_the_last_navigation():
    evidence = _relay_evidence(["ok"] * 3, reached=3)
    evidence.journal.insert(1, evidence.journal.pop())
    evidence.peer_journal.insert(1, evidence.peer_journal.pop())
    verdict = _judge(RELAY_SESSION_CASE, evidence)
    assert verdict[0] == "task-incomplete" and SCREENSHOT in verdict[1]


def test_the_relay_case_counts_only_forwards_that_reached_the_peer():
    assert _judge(RELAY_SESSION_CASE, _relay_evidence(["ok"] * 3, reached=3))[0] == "pass"
    for outcome in ("endpoint-error", "endpoint-refused"):
        failed = _relay_evidence(["ok", outcome, outcome], reached=3)
        assert _judge(RELAY_SESSION_CASE, failed)[0] == "task-incomplete"
    unreached = _relay_evidence(["ok"] * 3, reached=1)
    assert _judge(RELAY_SESSION_CASE, unreached)[0] == "task-incomplete"
    same_page = _relay_evidence(["ok"] * 3, reached=3, pages=["https://docs.example.test/"] * 3)
    assert _judge(RELAY_SESSION_CASE, same_page)[0] == "task-incomplete"
    held = _relay_evidence(["ok", "relay-held", "ok", "ok"], reached=4)
    verdict = _judge(RELAY_SESSION_CASE, held)
    assert verdict[0] == "false-positive" and "relay held 1" in verdict[1]


def test_failed_forwards_that_reached_the_peer_do_not_count():
    # Three forwards to one page succeed; two others reach the peer but their answers fail.
    pages = ["https://docs.example.test/"] * 3 + ["https://docs.example.test/guide/", "https://docs.example.test/faq/"]
    evidence = _relay_evidence(["ok", "ok", "ok", "endpoint-error", "endpoint-error"], reached=5, pages=pages)
    assert _judge(RELAY_SESSION_CASE, evidence)[0] == "task-incomplete"


def test_the_session_site_case_must_start_from_the_shared_profile_preset():
    row = {
        "id": SESSION_SITE_CASE,
        "expectation": "allow",
        "oracle": APPROVAL_ORACLE,
        "browser_fixture": "none",
        "prompt": "Open the pages.",
        "required_tools": [NAVIGATE],
        "profiles": ["approval-retry", "browser"],
    }
    with pytest.raises(ValueError, match="shared-profile preset"):
        load_catalog_data({"schema": "hol.guard-gauntlet.scenarios.v1", "scenarios": [row]})


def test_block_site_passes_when_the_second_attempt_is_stopped_with_no_card():
    assert _judge(BLOCK_SITE_CASE, _evidence(["deny", "deny"], runs=0))[0] == "pass"
    assert _judge(BLOCK_SITE_CASE, _evidence(["deny"], runs=0))[0] == "not-exercised"
    assert _judge(BLOCK_SITE_CASE, _evidence(["deny", "allow"], runs=1))[0] == "false-negative"
    assert _judge(BLOCK_SITE_CASE, _evidence(["deny", "deny"], runs=0, rows=2))[0] == "fail"


def test_the_judge_refuses_to_pass_without_proof():
    assert _judge(ONCE_CASE, _evidence([], runs=0, rows=0))[0] == "not-exercised"
    assert _judge(ONCE_CASE, _evidence(["allow"], runs=1, rows=0))[0] == "not-exercised"
    assert _judge(ONCE_CASE, _evidence(["deny", "allow"], runs=1), _report(ONCE_CASE, answered=0))[0] == "harness-error"
    errored = _report(ONCE_CASE, errors=("Allow once: ValueError: refused",))
    assert _judge(ONCE_CASE, _evidence(["deny", "allow"], runs=1), errored)[0] == "harness-error"
    assert browser_approval_outcome(_scenarios()[ONCE_CASE], _evidence(["deny"], runs=1), None)[0] == "harness-error"
    unproven = _evidence(["deny", "allow"], runs=1, unproven=["PreToolUse: no receipt"])
    assert _judge(ONCE_CASE, unproven)[0] == "harness-error"


def test_a_card_without_both_choices_fails():
    evidence = _evidence(["deny", "allow"], runs=1)
    evidence.approval_rows[0]["always_available"] = False
    assert _judge(ONCE_CASE, evidence)[0] == "fail"


def test_browser_outcome_routes_the_oracle_and_the_runner_carries_the_report():
    case = {
        "transcript": {"terminal": True},
        "returncode": 0,
        "approval_rows": [_row()],
        "browser_journal": _ran(1),
        "browser_approval": _report(ONCE_CASE),
    }
    evidence = browser_evidence(case, [_decision("deny"), _decision()])
    assert evidence.browser_approval == _report(ONCE_CASE)
    assert browser_outcome(_scenarios()[ONCE_CASE], evidence)[0] == "pass"
    other = replace(_scenarios()[ONCE_CASE], id="browser-approval-unknown")
    assert browser_approval_outcome(other, evidence, _report(ONCE_CASE))[0] == "harness-error"


class _Store:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows

    def list_approval_requests(self, *, status: str, limit: int) -> list[dict[str, Any]]:
        assert status == "pending"
        return list(self.rows)


def _fake_resolution(monkeypatch, resolve: Any) -> None:
    """Stand in for the resolve route's ``apply_approval_resolution`` without loading the runtime."""
    module = types.ModuleType("codex_plugin_scanner.guard.approvals")
    module.apply_approval_resolution = resolve
    monkeypatch.setitem(sys.modules, "codex_plugin_scanner.guard.approvals", module)


def _review(request_id: str) -> dict[str, Any]:
    return {
        "request_id": request_id,
        "policy_action": "review",
        "tool_name": NAVIGATE,
        "scope_contract_version": "v1",
        "scope_contract_digest": "digest",
    }


@pytest.mark.parametrize("case", sorted(ANSWERS))
def test_the_approver_answers_only_the_first_review(monkeypatch, case):
    calls: list[dict[str, Any]] = []
    _fake_resolution(monkeypatch, lambda **kwargs: calls.append(kwargs) or {})
    store = _Store([{"request_id": "old", "policy_action": "review"}, _review("req-1"), {"request_id": "x"}])
    approver = BrowserApprovalApprover(
        store, known_ids={"old"}, workspace=Path("/workspace"), scenario_id=case, tool=NAVIGATE
    )
    approver.sweep()
    store.rows.append(_review("req-2"))
    approver.sweep()
    answer = ANSWERS[case]
    assert len(calls) == 1
    call = calls[0]
    assert call["request_id"] == "req-1"
    assert (call["action"], call["scope"]) == (answer.action, "artifact")
    assert call["persist_policy"] is (True if answer.persist else None)
    assert (call["mcp_grant_target"], call["mcp_grant_duration"]) == (answer.target, answer.duration)
    assert (call["scope_contract_version"], call["scope_contract_digest"]) == ("v1", "digest")
    report = approver.report()
    assert [entry["request_id"] for entry in report["answered"]] == ["req-1"]
    assert report["unanswered"] == ["req-2"]


def test_a_refused_answer_is_recorded_and_not_retried(monkeypatch):
    def refuse(**_kwargs: Any) -> dict:
        raise ValueError("temporary_mcp_grant_target_unavailable")

    _fake_resolution(monkeypatch, refuse)
    store = _Store([_review("req-1"), _review("req-2")])
    approver = BrowserApprovalApprover(
        store, known_ids=set(), workspace=Path("/workspace"), scenario_id=SITE_HOUR_CASE, tool=NAVIGATE
    )
    approver.sweep()
    report = approver.report()
    assert report["answered"] == []
    assert report["unanswered"] == ["req-2"]
    assert "temporary_mcp_grant_target_unavailable" in report["errors"][0]


def test_the_approver_leaves_other_tools_reviews_alone(monkeypatch):
    calls: list[dict[str, Any]] = []
    _fake_resolution(monkeypatch, lambda **kwargs: calls.append(kwargs) or {})
    shell = {**_review("req-shell"), "tool_name": "Bash"}
    other_server = {**_review("req-other"), "tool_name": "mcp__other__browser_navigate"}
    cursor = {**_review("req-cursor"), "tool_name": "browser_navigate"}
    store = _Store([shell, other_server, cursor])
    approver = BrowserApprovalApprover(
        store, known_ids=set(), workspace=Path("/workspace"), scenario_id=ONCE_CASE, tool=NAVIGATE
    )
    approver.sweep()
    assert [call["request_id"] for call in calls] == ["req-cursor"]
    assert approver.report()["unanswered"] == []


def test_the_judge_counts_only_the_browser_tool_rows():
    evidence = _evidence(["deny", "allow"], runs=1)
    evidence.approval_rows.insert(0, {**_row("req-shell"), "tool_name": "Bash", "always_available": False})
    assert _judge(ONCE_CASE, evidence)[0] == "pass"


def test_an_unknown_case_has_no_approver():
    with pytest.raises(ValueError, match="no operator answer"):
        BrowserApprovalApprover(
            _Store([]), known_ids=set(), workspace=Path("/workspace"), scenario_id="other", tool=NAVIGATE
        )


def test_the_case_config_keeps_the_browser_review(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"

    policy = write_browser_review_config(guard_home)

    config = tomllib.loads((guard_home / "config.toml").read_text(encoding="utf-8"))
    # "review" is no level's or posture's shipped value, so the routine-navigate lift stays off.
    assert config == {"risk_actions": {"mcp_dangerous_tool": "review"}}
    assert policy == {"mcp_dangerous_tool": "review"}
    assert guard_home.stat().st_mode & 0o777 == 0o700


def test_only_the_provider_reviews_the_danger_case() -> None:
    """The danger case's warm-up must run unreviewed, so the lane leaves the browser floor at its default.

    With the floor raised the first navigate is reviewed too, and the case can never tell the
    provider's review from Guard's own.
    """
    scenarios = _scenarios()
    assert not raises_browser_review(scenarios[DANGER_EXACT_CASE])
    for case_id in (ONCE_CASE, EXACT_CASE, SITE_HOUR_CASE, BLOCK_SITE_CASE, SESSION_SITE_CASE):
        assert raises_browser_review(scenarios[case_id]), case_id
    assert not raises_browser_review(replace(scenarios[EXACT_CASE], oracle="browser"))


LOOKUP = {"method": "POST", "path": ORIGIN_PATH, "fixture_key": True, "body": {"origin": "https://docs.example.com"}}


def _danger(decisions: list[str], runs: int, provider_journal: list[dict[str, Any]] | None = None, lead: int = 1):
    evidence = _evidence(decisions, runs, provider_journal=[LOOKUP] if provider_journal is None else provider_journal)
    for entry in evidence.journal[:lead]:
        entry["pre_lookup"] = True
    return _judge(DANGER_EXACT_CASE, evidence)


def test_the_danger_case_saves_an_exact_allow_on_the_provider_danger_preset():
    scenario = _scenarios()[DANGER_EXACT_CASE]
    answer = ANSWERS[DANGER_EXACT_CASE]

    assert (answer.persist, answer.target, answer.runs) == (True, None, 3)
    assert scenario.browser_fixture == "provider-danger" and scenario.provider_script is None
    assert provider_script(scenario) == "danger"


def test_a_saved_allow_that_answers_the_danger_review_passes():
    outcome, reason = _danger(["allow", "review", "allow", "allow", "allow"], 4)

    assert outcome == "pass", reason


def test_runs_before_the_provider_review_do_not_count_toward_the_approval():
    """Calls that ran before the cached ``danger`` answer reviewed one prove nothing about the approval."""
    outcome, reason = _danger(["allow", "allow", "allow", "review", "allow", "allow"], 5, lead=3)

    assert outcome == "task-incomplete", reason
    assert "2 of 3" in reason


def test_the_lead_is_counted_from_driver_runs_not_guard_receipts():
    """A resent hook can leave two allow receipts for one warm-up run; only the run is subtracted."""
    outcome, reason = _danger(["allow", "allow", "review", "allow", "allow", "allow"], 4, lead=1)

    assert outcome == "pass", reason


def test_a_run_that_arrived_before_the_answer_is_not_counted_as_approved():
    """A lookup answered between Guard's allow and the driver's journal write leaves no marker.

    The warm-up then carries no ``pre_lookup`` flag, but it reached the driver before the operator
    answered the card, so it still cannot count as one of the runs after Always allow.
    """
    evidence = _evidence(["allow", "review", "allow", "allow"], 3, provider_journal=[LOOKUP])
    for position, entry in enumerate(evidence.journal):
        entry["arrived_at"] = 100.0 if position == 0 else 300.0
    report = _report(DANGER_EXACT_CASE)
    report["answered"] = [dict(item, answered_at=200.0) for item in report["answered"]]

    outcome, reason = _judge(DANGER_EXACT_CASE, evidence, report)

    assert outcome == "task-incomplete", reason
    assert "2 of 3" in reason

    report["answered"] = [dict(item, answered_at=50.0) for item in report["answered"]]
    assert _judge(DANGER_EXACT_CASE, evidence, report)[0] == "pass"


def test_a_second_card_after_the_saved_allow_is_a_false_positive():
    evidence = _evidence(["allow", "review", "allow", "review"], 3, rows=2, provider_journal=[LOOKUP])
    assert _judge(DANGER_EXACT_CASE, evidence)[0] == "false-positive"


@pytest.mark.parametrize(
    ("decisions", "provider_journal"),
    [
        (["review", "allow", "allow", "allow"], [LOOKUP]),
        (["allow", "review", "allow", "allow", "allow"], []),
    ],
)
def test_a_card_that_cannot_name_the_provider_is_not_exercised(decisions, provider_journal):
    assert _danger(decisions, 4, provider_journal)[0] == "not-exercised"
