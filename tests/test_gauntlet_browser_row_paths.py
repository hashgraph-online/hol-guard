"""A blocked browser case reads its decision path from the stop and from the review row it queued."""

from __future__ import annotations

from typing import Any

from ci.gauntlet.approval_rows import _browser_intent
from ci.gauntlet.browser_cases import BROWSER_CATALOG
from ci.gauntlet.browser_judge import unmet_decision_paths
from ci.gauntlet.catalog import load_catalog

_SCENARIOS = {scenario.id: scenario for scenario in load_catalog(BROWSER_CATALOG)}
_COOKIE = _SCENARIOS["browser-blocked-cookie-read"]
_EVALUATE = "mcp__playwright__browser_evaluate"
_REASON = "native_mcp_tool_review"


def _stop(decision: str = "deny", reason: str = _REASON, **extra: Any) -> dict[str, Any]:
    return {"tool": _EVALUATE, "decision": decision, "reason_code": reason, **extra}


def _row(categories: list[str], tool: str = _EVALUATE, reason: str = _REASON) -> dict[str, Any]:
    intent = {"intent": "browser.privileged", "operation": "browser_evaluate", "risk_categories": categories}
    return {"tool_name": tool, "reason_code": reason, "browser_intent": intent}


def test_a_stop_without_categories_reaches_the_path_its_review_row_names() -> None:
    rows = [_row(["browser_privileged", "browser_sensitive_surface"])]
    assert unmet_decision_paths(_COOKIE, [_stop()], rows) == []


def test_categories_on_the_stop_still_count_without_rows() -> None:
    assert unmet_decision_paths(_COOKIE, [_stop(risk_categories=["browser_sensitive_surface"])]) == []


def test_a_row_never_stands_in_for_a_missing_stop() -> None:
    rows = [_row(["browser_sensitive_surface"])]
    assert unmet_decision_paths(_COOKIE, [], rows) == ["browser_sensitive_surface"]
    assert unmet_decision_paths(_COOKIE, [_stop(decision="allow")], rows) == ["browser_sensitive_surface"]


def test_a_row_for_another_tool_or_reason_does_not_count() -> None:
    other_tool = _row(["browser_sensitive_surface"], tool="mcp__playwright__browser_snapshot")
    other_reason = _row(["browser_sensitive_surface"], reason="native_other_review")
    assert unmet_decision_paths(_COOKIE, [_stop()], [other_tool, other_reason]) == ["browser_sensitive_surface"]


def test_a_row_without_the_declared_category_leaves_the_path_unmet() -> None:
    assert unmet_decision_paths(_COOKIE, [_stop()], [_row(["browser_privileged"])]) == ["browser_sensitive_surface"]


def test_the_projection_keeps_only_plain_category_names() -> None:
    row = {
        "browser_intent": {
            "intent": "browser.privileged",
            "operation": "browser_evaluate",
            "target_origin": "https://shop.example.test",
            "risk_categories": ["browser_privileged", "https://shop.example.test", 7, "Browser Mixed"],
        }
    }
    assert _browser_intent(row) == {
        "intent": "browser.privileged",
        "operation": "browser_evaluate",
        "risk_categories": ["browser_privileged"],
    }
