"""Judge tests for the provider danger case, whose card a cached provider answer raises."""

from __future__ import annotations

from typing import Any

import pytest

from ci.gauntlet.browser_approval import ANSWERS, DANGER_EXACT_CASE
from ci.gauntlet.browser_provider import provider_script
from ci.gauntlet.provider_stub import ORIGIN_PATH
from tests.test_gauntlet_browser_approval import _evidence, _judge, _report, _scenarios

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
