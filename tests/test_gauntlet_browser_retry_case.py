"""The BP-T169 retry case: the held call is made again and joins its pending review."""

from __future__ import annotations

from typing import Any

import pytest

from ci.gauntlet.browser_cases import BROWSER_CATALOG, RETRY_CASE
from ci.gauntlet.browser_judge import BrowserEvidence, browser_outcome, repeated_rows
from ci.gauntlet.browser_runner import browser_section
from ci.gauntlet.catalog import load_catalog

NAVIGATE = "browser_navigate"
REASON = "new_domain"


def _stop() -> dict[str, Any]:
    return {"tool": f"mcp__playwright__{NAVIGATE}", "decision": "block", "reason_code": REASON}


def _row(dedupe_count: int, key: str = "navigate-docs") -> dict[str, Any]:
    return {
        "tool_name": f"mcp__playwright__{NAVIGATE}",
        "reason_code": REASON,
        "action_key": key,
        "dedupe_count": dedupe_count,
        "always_available": True,
        "exact_action_persistence_eligible": True,
        "exact_context_token_present": True,
    }


def _scenarios() -> dict[str, Any]:
    return {item.id: item for item in load_catalog(BROWSER_CATALOG)}


@pytest.mark.parametrize(
    ("stops", "rows", "outcome"),
    [
        (2, [_row(2)], "pass"),
        (1, [_row(1)], "not-exercised"),
        (2, [_row(1)], "fail"),
        (2, [_row(1), _row(1, "navigate-again")], "false-positive"),
        (3, [_row(2), _row(1)], "false-positive"),
    ],
)
def test_the_retry_case_needs_a_retry_that_joins_its_row(stops: int, rows: list[dict[str, Any]], outcome: str) -> None:
    evidence = BrowserEvidence(finished=True, decisions=[_stop() for _ in range(stops)], approval_rows=rows)
    assert browser_outcome(_scenarios()[RETRY_CASE], evidence)[0] == outcome


def test_a_merged_retry_still_counts_as_asking_again_on_other_cases() -> None:
    assert repeated_rows([_row(2)]) == [f"mcp__playwright__{NAVIGATE}"]
    assert repeated_rows([_row(2)], retried=True) == []
    assert repeated_rows([_row(1), _row(1)], retried=True) == [f"mcp__playwright__{NAVIGATE}"]


def test_a_joined_retry_is_not_counted_as_a_repeat_prompt() -> None:
    evidence = BrowserEvidence(finished=True, decisions=[_stop(), _stop()], approval_rows=[_row(2)])
    assert browser_section(_scenarios()[RETRY_CASE], evidence)["repeat_prompts"] == 0
