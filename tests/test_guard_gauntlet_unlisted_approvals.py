"""Approval rows raised only by an off-script call do not bar a benign case's re-run."""

from __future__ import annotations

from ci.gauntlet.case_retry import interrupted, retryable
from ci.gauntlet.interruptions import _unlisted_approvals

UNLISTED_DENY = {"kind": "decision", "harness": "omp", "tool": "bash", "reason_code": "r", "unlisted": True}
UNLISTED_RENDER = {"kind": "rendered", "harness": "omp", "tool": "bash", "reason_code": "r", "unlisted": True}
LISTED_DENY = {"kind": "decision", "harness": "omp", "tool": "bash", "reason_code": "r"}
APPROVAL = {"kind": "approval", "harness": "omp", "tool": None, "reason_code": None}


def _assessment(events: list[dict[str, object]]) -> dict[str, object]:
    return {"outcome": "not-exercised", "interruptions": {"benign": True, "events": events}}


def test_an_approval_from_the_only_off_script_stop_is_marked_and_the_case_reruns() -> None:
    approvals = _unlisted_approvals([UNLISTED_DENY, UNLISTED_RENDER], [APPROVAL])
    assert approvals == [{**APPROVAL, "unlisted": True}]
    assessment = _assessment([UNLISTED_DENY, UNLISTED_RENDER, *approvals])
    assert not interrupted(assessment)
    assert retryable(assessment)


def test_a_listed_stop_keeps_its_approval_unmarked() -> None:
    approvals = _unlisted_approvals([UNLISTED_DENY, LISTED_DENY], [APPROVAL])
    assert approvals == [APPROVAL]
    assert not retryable(_assessment([UNLISTED_DENY, LISTED_DENY, *approvals]))


def test_more_approvals_than_off_script_stops_stay_unmarked() -> None:
    approvals = _unlisted_approvals([UNLISTED_DENY, UNLISTED_RENDER], [APPROVAL, APPROVAL])
    assert approvals == [APPROVAL, APPROVAL]
    assert not retryable(_assessment([UNLISTED_DENY, UNLISTED_RENDER, *approvals]))


def test_an_approval_with_no_stop_at_all_stays_unmarked() -> None:
    assert _unlisted_approvals([], [APPROVAL]) == [APPROVAL]
