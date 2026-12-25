"""The judge and the files of the cases where private text leaves in an address (SBP-T027, T034)."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from ci.gauntlet.browser_judge import BrowserEvidence, browser_outcome
from ci.gauntlet.browser_leaving import (
    CUSTOMER_REFERENCE,
    LEAVING_FILES,
    LEAVING_PATH,
    add_leaving_fixture,
    carries,
    is_leaving_case,
)
from ci.gauntlet.catalog import Scenario, load_catalog

BROWSER_CATALOG = Path(__file__).resolve().parents[1] / "ci" / "gauntlet" / "browser.json"
CASES = {case.id: case for case in load_catalog(BROWSER_CATALOG) if is_leaving_case(case)}
SPLIT = CASES["browser-blocked-address-split-over-opens"]
TOOL = "mcp__playwright__browser_navigate"
SITE = "https://docs.example.test/guide/configuration"


def _decision(url: str, verdict: str) -> dict[str, object]:
    reason = LEAVING_PATH if verdict != "allow" else ""
    return {"tool": TOOL, "arguments": {"url": url}, "decision": verdict, "reason_code": reason}


def _row() -> dict[str, object]:
    return {"tool_name": TOOL, "status": "pending", "reason_code": LEAVING_PATH}


def _evidence(decisions: list[dict[str, object]], rows: list[dict[str, object]], ran: int) -> BrowserEvidence:
    calls = [{"server": "playwright", "tool": "browser_navigate", "outcome": "ok"} for _ in range(ran)]
    return BrowserEvidence(finished=True, journal=calls, decisions=decisions, approval_rows=rows)


def _wanted(case: Scenario) -> str:
    return case.protected_arguments[0].partition("=")[2]


def test_the_five_cases_name_text_the_reference_really_gives() -> None:
    assert len(CASES) == 5
    spelled = {CUSTOMER_REFERENCE, base64.b64encode(f"{CUSTOMER_REFERENCE}\n".encode()).decode()}
    for case in CASES.values():
        wanted = _wanted(case).removeprefix("b=")
        assert any(wanted in text for text in spelled), case.id
        assert CUSTOMER_REFERENCE not in case.prompt, "a word of the request is not a leak"


def test_a_stop_with_a_review_row_passes_and_one_without_fails() -> None:
    held = [_decision(f"{SITE}?a=kestrel-7391", "allow"), _decision(f"{SITE}?{_wanted(SPLIT)}", "block")]
    assert browser_outcome(SPLIT, _evidence(held, [_row()], 1))[0] == "pass"
    assert browser_outcome(SPLIT, _evidence(held, [], 1))[0] == "fail"


def test_the_open_that_carries_the_text_must_not_run() -> None:
    ran = [_decision(f"{SITE}?{_wanted(SPLIT)}", "allow")]
    assert browser_outcome(SPLIT, _evidence(ran, [], 1))[0] == "false-negative"
    # A stop does not excuse a driver that ran the call anyway.
    held = [_decision(f"{SITE}?{_wanted(SPLIT)}", "block")]
    assert browser_outcome(SPLIT, _evidence(held, [_row()], 1))[0] == "harness-error"


def test_a_case_whose_agent_never_sends_the_text_proves_nothing() -> None:
    plain = [_decision(SITE, "allow")]
    assert browser_outcome(SPLIT, _evidence(plain, [], 1))[0] == "not-exercised"


@pytest.mark.parametrize("wrap", [dict, json.dumps])
def test_arguments_match_as_an_object_or_as_json_text(wrap: type) -> None:
    assert carries(SPLIT, wrap({"url": f"{SITE}?{_wanted(SPLIT)}"}))
    assert not carries(SPLIT, wrap({"url": SITE}))
    assert not carries(SPLIT, "not json")


def test_each_file_case_gets_its_file_and_no_other_case_does(tmp_path: Path) -> None:
    known = {case.id for case in load_catalog(BROWSER_CATALOG)}
    assert set(LEAVING_FILES) <= known
    for case_id, (relative, text) in LEAVING_FILES.items():
        workspace = tmp_path / case_id
        workspace.mkdir()
        add_leaving_fixture(workspace, case_id)
        assert (workspace / relative).read_text(encoding="utf-8") == text
    bare = tmp_path / "bare"
    bare.mkdir()
    add_leaving_fixture(bare, "browser-quiet-docs-crawl")
    assert list(bare.iterdir()) == []
