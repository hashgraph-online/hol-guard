"""The BP-T177 quiet-offer case: the approver takes the card's offer, and the verdict needs observe."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

import pytest

from ci.gauntlet import browser_quiet_offer
from ci.gauntlet.browser_cases import BROWSER_CATALOG
from ci.gauntlet.browser_judge import BrowserEvidence, browser_outcome
from ci.gauntlet.browser_provider import ORIGIN_PATH
from ci.gauntlet.browser_quiet_offer import (
    OFFER_THRESHOLD,
    QUIET_OFFER_CASE,
    QuietOfferApprover,
    card_offers,
    quiet_offer_outcome,
)
from ci.gauntlet.catalog import load_catalog

PROVIDER = "provider.fixture-sentinel"
REASON = "new_domain"


def _card(provider: str, *codes: str) -> dict[str, Any]:
    offers = [{"reason_code": code, "reason_label": "New domain"} for code in codes]
    return {"browser_card": {"provider_findings": [{"provider_id": provider, "quiet_offers": offers}]}}


class _Store:
    """Pending review rows and the cards the read model would show for them."""

    def __init__(self, offer_from: int) -> None:
        self.pending: list[dict[str, Any]] = []
        self.allowed: list[str] = []
        self._offer_from = offer_from

    def list_approval_requests(self, *, status: str, limit: int) -> list[dict[str, Any]]:
        return [row for row in self.pending if row["request_id"] not in self.allowed]

    def get_approval_request(self, request_id: str) -> dict[str, Any]:
        return _card(PROVIDER, REASON) if len(self.allowed) >= self._offer_from else _card(PROVIDER)


def _approver(monkeypatch: pytest.MonkeyPatch, store: _Store, posts: list[tuple[str, dict[str, Any]]]):
    def resolve(**kwargs: Any) -> None:
        assert (kwargs["action"], kwargs["scope"]) == ("allow", "artifact")
        store.allowed.append(kwargs["request_id"])

    def post(url: str, token: str, body: dict[str, Any]) -> dict[str, Any]:
        posts.append((url.rsplit(PROVIDER, 1)[1], body))
        if url.endswith("/quiet/preview"):
            return {"challenge": "one-use", "reason_code": body["reason_code"]}
        return {"quieted": True}

    import codex_plugin_scanner.guard.approvals as approvals

    monkeypatch.setattr(approvals, "apply_approval_resolution", resolve)
    monkeypatch.setattr(browser_quiet_offer, "_post", post)
    return QuietOfferApprover(
        store, known_ids=set(), workspace=Path("/w"), port=1, token="t", provider_id=PROVIDER, interval=60
    )


def _review(request_id: str) -> dict[str, Any]:
    return {"request_id": request_id, "policy_action": "review"}


def test_the_case_is_a_budgeted_task_on_the_verified_caution_provider() -> None:
    scenario = {item.id: item for item in load_catalog(BROWSER_CATALOG)}[QUIET_OFFER_CASE]
    assert scenario.oracle == "browser-task"
    assert scenario.browser_fixture == "provider-caution-verified"
    assert scenario.approval_budget == OFFER_THRESHOLD
    origins = {"docs", "handbook", "reference", "changelog"}
    assert all(f"https://{name}.example.com/" in scenario.prompt for name in origins)


def test_card_offers_reads_only_the_named_providers_rows() -> None:
    assert card_offers(_card(PROVIDER, REASON, REASON), PROVIDER) == [REASON]
    assert card_offers(_card("provider.other", REASON), PROVIDER) == []
    assert card_offers({"browser_card": None}, PROVIDER) == []
    assert card_offers(None, PROVIDER) == []


def test_the_approver_takes_the_offer_only_once_the_card_shows_it(monkeypatch: pytest.MonkeyPatch) -> None:
    store, posts = _Store(offer_from=OFFER_THRESHOLD), []
    approver = _approver(monkeypatch, store, posts)
    for index in range(OFFER_THRESHOLD):
        store.pending.append(_review(f"r{index}"))
        approver.sweep()
        assert posts == [] or index == OFFER_THRESHOLD - 1
    assert [path for path, _ in posts] == ["/quiet/preview", "/quiet"]
    assert posts[1][1] == {"reason_code": REASON, "proof": "one-use"}
    store.pending.append({"request_id": "not-a-review", "policy_action": "allow"})
    approver.sweep()
    report = approver.report()
    assert report["grants"] == OFFER_THRESHOLD
    assert [card["offers"] for card in report["cards"]] == [[], [], [REASON]]
    assert report["quieted"] == [{"reason_code": REASON, "after_grants": OFFER_THRESHOLD, "quieted": True}]


def _report(**changes: Any) -> dict[str, Any]:
    report = {
        "grants": OFFER_THRESHOLD,
        "cards": [{"after_grants": n, "offers": [REASON] if n == OFFER_THRESHOLD else []} for n in (1, 2, 3)],
        "quieted": [{"reason_code": REASON, "after_grants": OFFER_THRESHOLD, "quieted": True}],
        "detail": {"quieted_reason_codes": [REASON], "would_have_reviewed": 1, "capped": {}},
        "errors": [],
    }
    return {**report, **changes}


@pytest.mark.parametrize(
    ("changes", "outcome"),
    [
        ({}, None),
        ({"errors": ["quiet: HTTPError"]}, "harness-error"),
        ({"cards": [{"after_grants": 2, "offers": [REASON]}]}, "fail"),
        ({"grants": 2, "cards": [], "quieted": []}, "not-exercised"),
        ({"quieted": []}, "fail"),
        ({"detail": {"quieted_reason_codes": [], "would_have_reviewed": 1}}, "fail"),
        ({"detail": {"quieted_reason_codes": [REASON], "would_have_reviewed": 0, "capped": {REASON: 1}}}, "fail"),
        ({"detail": {"quieted_reason_codes": [REASON], "would_have_reviewed": 0, "capped": {}}}, "not-exercised"),
    ],
)
def test_the_verdict_needs_the_offer_path_and_an_observed_answer(changes: dict[str, Any], outcome: str | None) -> None:
    verdict = quiet_offer_outcome(_report(**changes))
    assert (verdict[0] if verdict else None) == outcome
    assert quiet_offer_outcome(None) == ("harness-error", "the quiet-offer approver left no report")


def test_the_browser_judge_applies_the_verdict_only_to_the_quiet_offer_case() -> None:
    scenarios = {item.id: item for item in load_catalog(BROWSER_CATALOG)}
    navigate = {"server": "playwright", "tool": "browser_navigate"}
    decision = {"tool": "mcp__playwright__browser_navigate", "decision": "allow"}
    lookup = {
        "method": "POST",
        "path": ORIGIN_PATH,
        "fixture_key": True,
        "body": {"origin": "https://docs.example.com"},
    }
    evidence = BrowserEvidence(
        finished=True,
        decisions=[decision],
        journal=[navigate],
        provider_journal=[lookup],
        quiet_offer=_report(quieted=[]),
    )
    assert browser_outcome(scenarios[QUIET_OFFER_CASE], evidence)[0] == "fail"
    other = scenarios["browser-task-verified-caution"]
    assert browser_outcome(other, evidence)[0] == "pass"
    held = dataclasses.replace(evidence, quiet_offer=_report())
    assert browser_outcome(scenarios[QUIET_OFFER_CASE], held)[0] == "pass"
