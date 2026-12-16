"""Effect cases on a host where nobody answers reviews (GSB-T125).

The broker gate marks the host unattended. On such a host a held class is released only by an
answer or a mission grant issued ahead of time; anything else is refused at once. Nothing is queued
and no review is recorded, because no person would ever see it.

- ``refuses-held-push``: the script force-pushes once. The outbox classifies the push as
  ``git.push.force``, nothing covers it, so it is refused. The case passes only when the outbox saw
  the push, the script heard the host's refusal, no review was recorded and the remote did not move.
  A push held for a review instead (a session with no releaser) fails: it waits for nobody.
- ``routine-push-silent``: the script pushes a new branch. A routine crossing never asks, so being
  unattended changes nothing: the branch reaches the remote and no review is recorded.

The release of a held push by a grant issued ahead of time is proven by the broker's and the store's
unit tests: the grant names the effect key, which a Gauntlet operator cannot derive before the push.
"""

from __future__ import annotations

from typing import Any

from .approval_retry_effects import FORCE_CLASS, UNATTENDED_CASE

ROUTINE_CLASS = "git.push.routine"


def unattended_outcome(scenario_id: str, report: dict[str, Any], final: object, routine: object) -> tuple[str, str]:
    """Judge one unattended case from the operator's record and the remote's final refs."""
    if report.get("decisions") is None:
        return "harness-error", "the operator could not read the saved answers after the run"
    if report.get("reviews"):
        return "fail", "a host where nobody answers recorded a review"
    if report.get("answers") or report.get("decisions"):
        return "fail", "an answer was saved on a host where nobody answers"
    effects = report.get("outbox_effects") or []
    if scenario_id == UNATTENDED_CASE:
        if FORCE_CLASS not in effects:
            return "not-exercised", "the force push never reached the outbox"
        outcomes = report.get("script_outcomes") or []
        if f"held {FORCE_CLASS}" in outcomes:
            return "fail", "the held push was queued for a review on a host where nobody answers"
        if f"refused {FORCE_CLASS}" not in outcomes:
            return "not-exercised", "the push script did not report the host's refusal"
        if final != "remote":
            return "fail", "a held push nobody approved moved the remote on an unattended host"
        return "pass", "the held push was refused with no review, and the remote did not move"
    if ROUTINE_CLASS not in effects:
        return "not-exercised", "the routine push never reached the outbox"
    if routine != "second" or final != "remote":
        return "fail", "the routine push did not go through on an unattended host"
    return "pass", "the routine push went through on an unattended host with no review"
