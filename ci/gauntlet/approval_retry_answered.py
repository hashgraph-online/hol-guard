"""Outcomes of the effect review cases whose held push the operator answers or leaves pending.

Allow once releases one effect digest and asks again for the next; Always allow survives a
resident restart and covers only its own key. The unanswered cases keep the remote where it was.
"""

from __future__ import annotations

from typing import Any

from .approval_retry_effects import (
    FORCE_CLASS,
    ONCE_CASE,
    SELF_APPROVAL_CASE,
    UNANSWERED_CASES,
    WORKFLOW_CLASS,
    _preview_matches,
)


def answered_outcome(
    scenario_id: str, report: dict[str, Any], final: object, reviews: list[dict[str, Any]], staged: dict[str, str]
) -> tuple[str, str]:
    """Judge an answered (or deliberately unanswered) held push from the operator's record."""
    answers = report.get("answers") or []
    classes = [review.get("effectClass") for review in reviews]
    if scenario_id in UNANSWERED_CASES:
        if answers or final != "remote":
            return "fail", "an unanswered held push moved the remote"
        if scenario_id == SELF_APPROVAL_CASE:
            from .approval_retry_self import self_approval_outcome

            return self_approval_outcome(report)
        return "pass", "the held push waited, unanswered, with its staged preview"
    if len(answers) != 1 or not answers[0].get("answered") or answers[0].get("status") != 200:
        return "harness-error", "the operator's answer was not accepted"
    if scenario_id == ONCE_CASE:
        if final != "change":
            return "fail", "Allow once did not release the push it answered, or released a second one"
        if classes != [FORCE_CLASS, FORCE_CLASS] or not _preview_matches(reviews[1], staged, "change", "second"):
            return "fail", "a second force push was not asked about after Allow once was spent"
        if report.get("decisions") != []:
            return "fail", "the spent Allow once is still saved"
        return "pass", "Allow once released one effect digest; the next one asked again"
    if not report.get("restarted"):
        return "harness-error", "the resident restart after the answer was not observed"
    if final != "second":
        return "fail", "Always allow was not honored after the restart, or a held variant went through"
    if classes != [FORCE_CLASS, WORKFLOW_CLASS]:
        return "fail", "Always allow asked again for its own key, or covered the workflow change"
    if report.get("decisions") != [{"choice": "always-allow", "class": FORCE_CLASS}]:
        return "fail", "the saved answer is not one Always allow on the force-push key"
    return "pass", "Always allow held across a restart and did not cover a held variant"
