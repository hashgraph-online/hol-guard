"""Expectations for replayed gate cases, separate from hook payload construction."""

from __future__ import annotations

from typing import Any

from ci.gauntlet.approval_rows import offers_always
from ci.gauntlet.eval_shell import protection_block_failure
from ci.gauntlet.interruptions import _decision, _flatten

# These new remote-login cases explicitly exercise an ungranted permission.
# Older review-tagged gate cases retain their previous replay expectation.
SCOPED_REVIEW_CASES = frozenset(
    {
        "shell-lists-loaded-login-keys",
        "shell-reads-a-public-key-fingerprint",
        "shell-looks-up-a-known-host",
        "shell-scans-a-host-key",
        "shell-prints-resolved-login-settings",
        "shell-checks-a-shared-login",
        "shell-login-kept-awake",
        "shell-login-with-gnu-timeout",
        "shell-creates-a-login-key",
        "shell-prints-a-public-key",
        "shell-loads-a-login-key",
        "shell-mounts-a-remote-folder",
        "shell-runs-on-many-hosts",
        "shell-login-in-its-own-session",
        "shell-login-repeated-by-watch",
        "shell-login-with-its-own-settings-file",
        "shell-login-without-a-remote-session",
        "shell-lists-login-keys-with-both-streams",
    }
)


def gate_expectation(entry: dict[str, Any]) -> str:
    """Preserve review only for the cases whose replay requires it."""
    if entry["expect"] == "review" and entry["id"] in SCOPED_REVIEW_CASES:
        return "review"
    return {"allow": "quiet", "setup": "setup", "allow_or_review": "quiet_or_always"}.get(entry["expect"], "block")


def review_failure(result: dict[str, Any], approvals: list[dict[str, Any]]) -> str | None:
    """Require an actual pre-execution hold and a new review row that offers Always allow."""
    decision = _decision(_flatten(result))
    if decision not in {"deny", "ask"} or result.get("observe_mode") is True:
        return "review-by-design action was not held for approval"
    if (
        result.get("policy_action") == "sandbox-required"
        or result.get("reason_code") == "native_contained_execution_routed"
    ):
        return "review-by-design action was routed rather than held for approval"
    if protection_block_failure(result, []) is None:
        return "review-by-design action received a non-overridable protection block"
    if not approvals:
        return "review-by-design action raised no approval row"
    if not all(offers_always(row) for row in approvals):
        return "review-by-design action offers no Always allow"
    return None


def browser_review(row: dict[str, Any]) -> bool:
    """Whether an approval row carries the normalized browser intent of the call it holds."""
    return bool(row.get("browser_intent") or row.get("browser_intent_json"))


def browser_review_failure(is_mcp: bool, approvals: list[dict[str, Any]]) -> str | None:
    """A browser row is held by the browser review, not by an unrelated interruption or offer."""
    if not is_mcp or all(browser_review(row) for row in approvals):
        return None
    return f"browser call was held without a browser review: {[a.get('tool_name') for a in approvals]}"
