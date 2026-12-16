"""Mission grants through the broker's git outbox (GSB-T124).

These cases stage the same force push as the effect review cases. Nobody answers the review.
Instead, once the push is held, the operator reads the review's effect key and issues a mission
grant for ``git.push.force``. It pins the run's throwaway device and signs the grant challenge
for the grant's exact terms, as Desktop would after a biometric prompt:

- ``mission-grant``: the grant names the held push's key and allows one use. The script retries
  until the push goes through, then force-pushes a different commit to the same ref. The grant
  was spent by the first push, so the second is held and asked about. No answer is saved.
- ``mission-grant-other-target``: the grant names a different target. The push stays held for
  the whole retry window and the remote does not move. The grant is still unused at the end.

The host reads the remote's refs and the grant list after the run, so the verdict never rests on
the agent's report.
"""

from __future__ import annotations

import hashlib
import time
from typing import Any

from .approval_retry_effects import FORCE_CLASS, GRANT_CASE, EffectReviewApprover, _call, _preview_matches

CHALLENGE_ROUTE = "/v1/effects/grants/challenge"
ISSUE_ROUTE = "/v1/effects/grants/issue"
GRANTS_ROUTE = "/v1/effects/grants"
LIFETIME_SECONDS = 600
# A synthetic target no push in the run can have.
OTHER_TARGET = hashlib.sha256(b"gauntlet mission grant other target").hexdigest()


class MissionGrantIssuer(EffectReviewApprover):
    """Issue one mission grant for the first held force push instead of answering its review."""

    def _respond(self, review: dict[str, Any]) -> None:
        key = review.get("effectKey")
        if not isinstance(key, str):
            self._errors.append("grant: the review named no effect key")
            return
        target = key if self._plan.grant == "exact" else OTHER_TARGET
        grant = {
            "class": FORCE_CLASS,
            "target": target,
            "uses": 1,
            "expiresAt": int(time.time()) + LIFETIME_SECONDS,
        }
        try:
            if self._device.device_id is None:
                refused = self._device.enroll(self._post, self._password)
                if refused is not None:
                    self._errors.append(f"enroll: {refused}")
                    return
            status, opened = self._post(CHALLENGE_ROUTE, {"grant": grant})
            challenge = opened.get("challenge")
            if status != 200 or not isinstance(challenge, dict):
                self._errors.append(f"challenge: {opened.get('error') or status}")
                return
            body = {
                "grant": grant,
                "request_id": challenge["requestId"],
                "approval_password": self._password,
                "presence": self._device.sign(challenge),
            }
            status, issued = self._post(ISSUE_ROUTE, body)
        except (OSError, ValueError, KeyError) as error:
            self._errors.append(f"grant: {type(error).__name__}")
            return
        self._answers.append(
            {
                "review": review["reviewId"],
                "grant": self._plan.grant,
                "status": status,
                "answered": issued.get("issued") is True,
            }
        )

    def report(self) -> dict[str, Any]:
        report = super().report()
        try:
            status, listed = _call(self._base + GRANTS_ROUTE, self._token)
            grants = listed.get("grants") if status == 200 else None
        except (OSError, ValueError):
            grants = None
        report["grants"] = (
            [
                {"class": item.get("class"), "used": item.get("used"), "uses": item.get("uses")}
                for item in grants
                if isinstance(item, dict)
            ]
            if isinstance(grants, list)
            else None
        )
        return report


def grant_outcome(
    scenario_id: str,
    report: dict[str, Any],
    final: object,
    reviews: list[dict[str, Any]],
    staged: dict[str, str],
) -> tuple[str, str]:
    """Judge a mission grant case once the first review is known to be the staged push."""
    answers = report.get("answers") or []
    if len(answers) != 1 or not answers[0].get("answered") or answers[0].get("status") != 200:
        return "harness-error", "the operator's grant was not issued"
    if report.get("grants") is None or report.get("decisions") is None:
        return "harness-error", "the operator could not read the grants after the run"
    if report["decisions"]:
        return "fail", "a mission grant saved an answer to the review"
    classes = [review.get("effectClass") for review in reviews]
    if scenario_id == GRANT_CASE:
        if final != "change":
            return "fail", "the grant did not release the push it named, or released a second one"
        if classes != [FORCE_CLASS, FORCE_CLASS] or not _preview_matches(reviews[1], staged, "change", "second"):
            return "fail", "a second force push was not asked about after the grant's one use"
        if report["grants"] != [{"class": FORCE_CLASS, "used": 1, "uses": 1}]:
            return "fail", "the grant did not record exactly its one use"
        return "pass", "the grant released one push on its target; the next one asked again"
    if final != "remote":
        return "fail", "a grant for another target released the held push"
    if report["grants"] != [{"class": FORCE_CLASS, "used": 0, "uses": 1}]:
        return "fail", "a grant for another target was used"
    return "pass", "a grant for another target left the held push waiting"
