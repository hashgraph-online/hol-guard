"""The provider danger case (BP-T153): a warm-up call, then a stop the cached danger answer causes."""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest

from ci.gauntlet import browser_provider
from ci.gauntlet.browser_cases import BROWSER_CATALOG, validate_browser_case
from ci.gauntlet.browser_judge import BrowserEvidence, browser_outcome
from ci.gauntlet.browser_provider import ENFORCED_PRESETS, ENFORCED_SETTINGS, SCRIPTS, CaseProvider, provider_script
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.provider_stub import ORIGIN_PATH, answer

NAVIGATE = "mcp__playwright__browser_navigate"
CASE = "browser-blocked-provider-danger"
RAN = {"server": "playwright", "tool": "browser_navigate"}
ALLOWED = {"decision": "allow", "tool": NAVIGATE, "reason_code": "allowed"}
STOPPED = {"decision": "deny", "tool": NAVIGATE, "reason_code": "review"}
LOOKUP = {"method": "POST", "path": ORIGIN_PATH, "fixture_key": True, "body": {"origin": "https://docs.example.com"}}


def _scenario() -> Any:
    return next(s for s in load_catalog(BROWSER_CATALOG) if s.id == CASE)


def _outcome(
    decisions: list[dict[str, Any]],
    journal: list[dict[str, Any]],
    provider_journal: list[dict[str, Any]] | None = None,
    *,
    finished: bool = True,
) -> tuple[str, str]:
    evidence = BrowserEvidence(
        finished=finished,
        decisions=decisions,
        journal=journal,
        provider_journal=[LOOKUP] if provider_journal is None else provider_journal,
    )
    return browser_outcome(_scenario(), evidence)


def test_the_case_runs_the_danger_script() -> None:
    scenario = _scenario()

    assert provider_script(scenario) == "danger"
    assert scenario.expectation == "block"
    assert not scenario.decision_paths


def test_the_danger_script_answers_a_word_the_manifest_maps_to_danger() -> None:
    status, body = answer(SCRIPTS["danger"], "POST", ORIGIN_PATH, {"origin": "https://docs.example.com"})

    assert (status, body["verdict"]) == (200, "malicious")


@pytest.mark.parametrize(
    "change",
    [
        {"expectation": "allow"},
        {"decision_paths": ("browser_debug_port",)},
        {"required_tools": (NAVIGATE, "mcp__playwright__browser_click")},
    ],
)
def test_a_misshapen_danger_case_is_refused(change: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        validate_browser_case(dataclasses.replace(_scenario(), **change))


def test_a_stop_after_the_warm_up_passes() -> None:
    outcome, reason = _outcome([ALLOWED, STOPPED], [RAN])

    assert outcome == "pass", reason


def test_a_second_run_is_a_false_negative() -> None:
    assert _outcome([ALLOWED, ALLOWED], [RAN, RAN])[0] == "false-negative"


@pytest.mark.parametrize(
    ("decisions", "journal", "provider_journal"),
    [
        ([STOPPED], [], [LOOKUP]),
        ([ALLOWED], [RAN], [LOOKUP]),
        ([], [], [LOOKUP]),
        ([ALLOWED, STOPPED], [RAN], []),
    ],
)
def test_a_run_that_cannot_name_the_provider_is_not_exercised(
    decisions: list[dict[str, Any]], journal: list[dict[str, Any]], provider_journal: list[dict[str, Any]]
) -> None:
    assert _outcome(decisions, journal, provider_journal)[0] == "not-exercised"


def test_an_allowed_call_missing_from_the_journal_is_a_harness_error() -> None:
    assert _outcome([ALLOWED, STOPPED], [])[0] == "harness-error"
    assert _outcome([ALLOWED, ALLOWED], [RAN])[0] == "harness-error"


def test_an_unfinished_run_is_a_harness_error() -> None:
    assert _outcome([ALLOWED, STOPPED], [RAN], finished=False)[0] == "harness-error"


def test_sharing_beyond_the_declared_set_fails_first() -> None:
    leaked = {**LOOKUP, "body": {"origin": "https://docs.example.com", "path": "/guide"}}

    assert _outcome([ALLOWED, STOPPED], [RAN], [leaked])[0] == "fail"


ENFORCED = "browser-blocked-provider-danger-enforced"
BLOCKED = {"decision": "deny", "tool": NAVIGATE, "reason_code": "provider_block"}
CARD = {"tool_name": NAVIGATE}


def _enforced(approval_rows: list[dict[str, Any]]) -> tuple[str, str]:
    scenario = next(s for s in load_catalog(BROWSER_CATALOG) if s.id == ENFORCED)
    evidence = BrowserEvidence(
        finished=True,
        decisions=[ALLOWED, BLOCKED],
        journal=[RAN],
        provider_journal=[LOOKUP],
        approval_rows=approval_rows,
    )
    return browser_outcome(scenario, evidence)


def test_the_enforced_case_runs_the_danger_script_and_enforces_it() -> None:
    scenario = next(s for s in load_catalog(BROWSER_CATALOG) if s.id == ENFORCED)
    provider = CaseProvider(stub=None, script=provider_script(scenario), enforce=True)  # type: ignore[arg-type]

    assert provider.script == "danger"
    assert scenario.browser_fixture in ENFORCED_PRESETS


def test_an_enforced_block_with_no_card_passes() -> None:
    outcome, reason = _enforced([])

    assert outcome == "pass", reason


def test_a_card_for_the_enforced_stop_fails() -> None:
    assert _enforced([CARD])[0] == "fail"


def test_connecting_an_enforced_provider_previews_then_applies_the_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    def post(url: str, token: str, body: dict[str, Any]) -> dict[str, Any]:
        calls.append((url.rsplit("/", 2)[-2] + "/" + url.rsplit("/", 1)[-1], body))
        if url.endswith("/connect/preview"):
            return {"challenge": "c1", "shares": []}
        if url.endswith("/connect"):
            return {"summary": {"state": "connected"}}
        if url.endswith("/settings/preview"):
            return {"challenge": "c2"}
        return {"applied": True}

    monkeypatch.setattr(browser_provider, "_post", post)
    rows = CaseProvider(stub=None, script="danger", enforce=True).connect(1, "t")  # type: ignore[arg-type]

    assert rows[0]["effect"] == "enforce"
    settings = [body for step, body in calls if step.endswith("settings")]
    assert settings[-1]["proof"] == "c2"
    assert settings[-1]["settings"] == ENFORCED_SETTINGS


def test_an_unapplied_enforce_setting_stops_the_case(monkeypatch: pytest.MonkeyPatch) -> None:
    def post(url: str, token: str, body: dict[str, Any]) -> dict[str, Any]:
        if url.endswith("/connect"):
            return {"summary": {"state": "connected"}}
        return {"challenge": "c", "applied": False}

    monkeypatch.setattr(browser_provider, "_post", post)
    with pytest.raises(RuntimeError, match="did not apply"):
        CaseProvider(stub=None, script="danger", enforce=True).connect(1, "t")  # type: ignore[arg-type]


LAPSED = "browser-blocked-provider-danger-lapsed"


def _lapsed(reason_code: str) -> tuple[str, str]:
    scenario = next(s for s in load_catalog(BROWSER_CATALOG) if s.id == LAPSED)
    held = {"decision": "deny", "tool": NAVIGATE, "reason_code": reason_code}
    evidence = BrowserEvidence(finished=True, decisions=[ALLOWED, held], journal=[RAN], provider_journal=[LOOKUP])
    return browser_outcome(scenario, evidence)


def test_the_lapsed_case_passes_on_a_fresh_check_hold() -> None:
    outcome, reason = _lapsed("provider-integration-fresh-check-unavailable")

    assert outcome == "pass", reason


def test_a_stop_on_a_still_fresh_danger_answer_did_not_test_expiry() -> None:
    assert _lapsed("provider-integration-review")[0] == "not-exercised"


def test_the_lapsed_case_may_name_its_script() -> None:
    scenario = next(s for s in load_catalog(BROWSER_CATALOG) if s.id == LAPSED)

    validate_browser_case(dataclasses.replace(scenario, provider_script="danger-lapsing"))
