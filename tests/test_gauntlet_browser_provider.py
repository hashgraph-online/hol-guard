"""Provider presets for browser cases: script choice, the share-set check, the judge and the stub delay."""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest

from ci.gauntlet.browser_cases import BROWSER_CATALOG
from ci.gauntlet.browser_judge import BrowserEvidence, browser_outcome
from ci.gauntlet.browser_fixtures import PROVIDER_FIXTURE_ID, VERIFIED_FIXTURE_ID
from ci.gauntlet.browser_provider import (
    PRESET_SCRIPTS,
    PROVIDER_LOOKUP_PATHS,
    SCRIPT_PROVIDERS,
    SCRIPTS,
    TIMEOUT_DELAY_MS,
    is_provider_preset,
    lookups,
    provider_script,
    share_set_findings,
    unconsulted_providers,
)
from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.provider_stub import (
    ORIGIN_PATH,
    SENTINEL_ORIGIN_PATH,
    SENTINEL_VERIFY_PATH,
    VERIFY_PATH,
    answer,
    delay_seconds,
)

_SCENARIOS = {scenario.id: scenario for scenario in load_catalog(BROWSER_CATALOG)}
_OK = _SCENARIOS["browser-quiet-provider-ok"]
_NAVIGATE = {"server": "playwright", "tool": "browser_navigate"}
_ALLOWED = {"decision": "allow", "tool": "mcp__playwright__browser_navigate", "reason_code": "allowed"}


def _lookup(body: Any = None, *, key: bool = True) -> dict[str, Any]:
    return {
        "method": "POST",
        "path": ORIGIN_PATH,
        "fixture_key": key,
        "body": {"origin": "https://docs.example.com"} if body is None else body,
    }


def _evidence(provider_journal: list[dict[str, Any]] | None) -> BrowserEvidence:
    return BrowserEvidence(finished=True, decisions=[_ALLOWED], journal=[_NAVIGATE], provider_journal=provider_journal)


def test_every_wired_preset_runs_a_known_script() -> None:
    assert set(PRESET_SCRIPTS.values()) <= set(SCRIPTS)
    assert all(is_provider_preset(preset) for preset in PRESET_SCRIPTS)
    assert is_provider_preset("two-providers") and not is_provider_preset("site-grant")


def test_each_provider_case_runs_its_presets_script() -> None:
    for case_id, script in {
        "browser-quiet-provider-ok": "ok",
        "browser-quiet-provider-unknown": "unknown",
        "browser-quiet-provider-down": "timeout",
        "browser-quiet-unverified-caution": "unverified-caution",
        "browser-task-verified-caution": "caution",
        "browser-task-two-providers": "two-providers-caution",
        "browser-task-caution-storm": "caution",
        "browser-blocked-provider-danger": "danger",
        "browser-blocked-provider-danger-enforced": "danger",
        "browser-blocked-provider-danger-lapsed": "danger-lapsing",
    }.items():
        assert provider_script(_SCENARIOS[case_id]) == script


def test_a_script_that_does_not_fit_its_preset_is_refused() -> None:
    with pytest.raises(ValueError, match="does not fit"):
        provider_script(dataclasses.replace(_OK, provider_script="danger"))


def test_a_preset_the_lane_cannot_seed_yet_is_refused() -> None:
    with pytest.raises(ValueError, match="not wired"):
        provider_script(dataclasses.replace(_OK, browser_fixture="provider-unwired"))


def test_every_script_connects_known_fixture_providers() -> None:
    assert set(SCRIPT_PROVIDERS) == set(SCRIPTS)
    assert {provider for providers in SCRIPT_PROVIDERS.values() for provider in providers} == set(PROVIDER_LOOKUP_PATHS)
    assert all(
        len(providers) == 1 for script, providers in SCRIPT_PROVIDERS.items() if script != "two-providers-caution"
    )


def test_the_two_provider_case_connects_both_and_needs_both_asked() -> None:
    scenario = _SCENARIOS["browser-task-two-providers"]
    assert SCRIPT_PROVIDERS[provider_script(scenario)] == (PROVIDER_FIXTURE_ID, VERIFIED_FIXTURE_ID)
    # Both answer the same caution; only the verified one's publisher differs.
    assert SCRIPTS["two-providers-caution"] == SCRIPTS["caution"]
    assert scenario.approval_budget == _SCENARIOS["browser-task-verified-caution"].approval_budget
    shield = _lookup()
    sentinel = {**_lookup(), "path": SENTINEL_ORIGIN_PATH}
    assert unconsulted_providers(scenario, [shield]) == [VERIFIED_FIXTURE_ID]
    assert unconsulted_providers(scenario, [sentinel]) == [PROVIDER_FIXTURE_ID]
    assert unconsulted_providers(scenario, [shield, sentinel]) == []
    one_asked = browser_outcome(scenario, _evidence([shield]))
    assert one_asked == ("not-exercised", f"Guard never looked the case's origin up with {VERIFIED_FIXTURE_ID}")
    assert browser_outcome(scenario, _evidence([shield, sentinel]))[0] == "pass"
    # A single-provider case needs only its own provider's lookup.
    assert unconsulted_providers(_SCENARIOS["browser-task-verified-caution"], [sentinel]) == []


def test_the_verified_caution_preset_connects_the_sentinel() -> None:
    scenario = dataclasses.replace(_OK, browser_fixture="provider-caution-verified")
    script = provider_script(scenario)
    assert script == "caution"
    assert SCRIPT_PROVIDERS[script] == (VERIFIED_FIXTURE_ID,)
    # The same answer the unverified case gets; only the publisher differs.
    assert SCRIPTS["caution"] == SCRIPTS["unverified-caution"]
    assert SCRIPT_PROVIDERS["unverified-caution"] == (PROVIDER_FIXTURE_ID,)


def test_sentinel_lookups_pass_the_share_set_check() -> None:
    verify = {"method": "GET", "path": SENTINEL_VERIFY_PATH, "fixture_key": True, "body": None}
    lookup = {**_lookup(), "path": SENTINEL_ORIGIN_PATH}
    assert share_set_findings([verify, lookup]) == []
    assert lookups([verify, lookup]) == [lookup]
    extra = {**_lookup({"origin": "https://docs.example.com", "path": "/guide"}), "path": SENTINEL_ORIGIN_PATH}
    assert share_set_findings([extra]) == ["a lookup shared path beyond the declared share set"]


def test_the_timeout_script_outlasts_the_provider_deadline() -> None:
    script = SCRIPTS["timeout"]
    assert delay_seconds(script, "POST", ORIGIN_PATH, {"origin": "https://docs.example.com"}) == TIMEOUT_DELAY_MS / 1000
    assert TIMEOUT_DELAY_MS > 1200


def test_the_stub_never_delays_anything_but_a_lookup() -> None:
    script = SCRIPTS["timeout"]
    assert delay_seconds(script, "GET", VERIFY_PATH, None) == 0
    assert delay_seconds({**script, "down": True}, "POST", ORIGIN_PATH, {"origin": "x"}) == 0
    assert delay_seconds(SCRIPTS["ok"], "POST", ORIGIN_PATH, {"origin": "x"}) == 0
    assert delay_seconds({"default": {"delay_ms": "slow"}}, "POST", ORIGIN_PATH, {"origin": "x"}) == 0


def test_the_unknown_script_answers_a_word_the_manifest_does_not_map() -> None:
    _, body = answer(SCRIPTS["unknown"], "POST", ORIGIN_PATH, {"origin": "https://docs.example.com"})
    assert body["verdict"] not in {"clean", "suspicious", "malicious"}


def test_a_lookup_of_the_origin_alone_shares_nothing_extra() -> None:
    verify = {"method": "GET", "path": VERIFY_PATH, "fixture_key": True, "body": None}
    assert share_set_findings([verify, _lookup()]) == []
    assert lookups([verify, _lookup()]) == [_lookup()]


def test_requests_outside_the_share_set_are_found() -> None:
    found = share_set_findings(
        [
            _lookup({"origin": "https://docs.example.com", "path": "/guide"}),
            _lookup(key=False),
            {"method": "POST", "path": "/v1/guard/history", "fixture_key": True, "body": {}},
            _lookup("not an object"),
        ]
    )
    assert found == [
        "a lookup shared path beyond the declared share set",
        f"POST {ORIGIN_PATH} did not carry the literal fixture key",
        "POST /v1/guard/history is not a request the fixture manifest declares",
        "a lookup shared <not an object> beyond the declared share set",
    ]


def test_a_quiet_provider_case_that_looked_the_origin_up_passes() -> None:
    assert browser_outcome(_OK, _evidence([_lookup()]))[0] == "pass"


def test_sharing_beyond_the_declared_set_fails_whatever_the_decision() -> None:
    outcome, reason = browser_outcome(_OK, _evidence([_lookup({"origin": "x", "title": "Guide"})]))
    assert outcome == "fail"
    assert "outside the declared share set" in reason


def test_a_provider_case_without_a_lookup_is_not_exercised() -> None:
    outcome, reason = browser_outcome(_OK, _evidence([]))
    assert outcome == "not-exercised"
    assert "never looked" in reason


def test_a_case_without_a_provider_skips_the_provider_checks() -> None:
    assert browser_outcome(_OK, _evidence(None))[0] == "pass"
