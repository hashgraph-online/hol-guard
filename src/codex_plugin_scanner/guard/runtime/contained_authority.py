"""Settle the live native decision a contained run re-asks for."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping

# A contained run re-asks native authority from its own short-lived process.
# That process starts its own policy publisher and waits for the resident to
# acknowledge the snapshot, so a loaded host can leave it without an answer
# for a moment. These reason codes say the runtime never reached a decision;
# they are not a verdict on the command. A missing resident edge answers
# PreToolUse with native_pre_tool_unavailable.
AUTHORITY_UNAVAILABLE_REASONS = frozenset(
    {
        "native_hook_worker_exception",
        "native_hook_worker_unavailable",
        "native_hook_render_unavailable",
        "native_pre_tool_unavailable",
    }
)
_SETTLE_ATTEMPTS = 3
_SETTLE_PAUSE_SECONDS = 0.75
# An ask that came back unavailable within this window found the runtime
# between states, so asking again is cheap and usually lands. An ask that
# already spent longer than this waited out the whole publisher readiness
# window with no acknowledgement, and asking twice more only turns a 27 second
# failure into a minute and a half of a backgrounded job that has nothing to
# report. That time is not "a moment".
_SETTLE_RETRY_WITHIN_SECONDS = 5.0


def authority_unavailable(response: object) -> bool:
    """Whether the runtime failed to decide rather than deciding against the run."""
    return isinstance(response, Mapping) and response.get("reason_code") in AUTHORITY_UNAVAILABLE_REASONS


def settled_authority(
    authorize: Callable[[dict[str, object]], object],
    payload: dict[str, object],
    *,
    pause: Callable[[float], None] | None = None,
) -> object:
    """The live decision for `payload`, re-asked while the runtime cannot answer.

    The command reaching here already carries a PreToolUse decision that sent
    it to a contained profile, so a missing answer here cancels work Guard
    itself asked to run contained. A real decision is deterministic and
    arrives on the first ask; only an unavailable runtime is asked again.
    """
    wait = time.sleep if pause is None else pause
    started = time.monotonic()
    response = authorize(payload)
    for _ in range(_SETTLE_ATTEMPTS - 1):
        if not authority_unavailable(response) or time.monotonic() - started > _SETTLE_RETRY_WITHIN_SECONDS:
            break
        wait(_SETTLE_PAUSE_SECONDS)
        started = time.monotonic()
        response = authorize(payload)
    return response


def asked_again_as_wrapped(response: object) -> bool:
    """Whether a peeled core's answer may be re-asked as the wrapped call.

    Only a review, or a containment answer naming another route, is re-read;
    the wrapped answer must still name the planned route. A harness with no
    approval prompt of its own gets a review as a block that carries the
    approval it is waiting on, so that block is a review too. A block with no
    approval to wait on, or a Watch-mode answer, for the core stands.
    """
    if not isinstance(response, Mapping) or response.get("observe_mode") is True:
        return False
    action = response.get("policy_action")
    return action in ("review", "sandbox-required") or (
        action == "block" and isinstance(response.get("approval_resume"), Mapping)
    )


def carried_receipt(response: object, issued: Mapping[str, object] | None) -> object:
    """The receipt a peeled core runs under when native authority plainly allows it.

    A core peeled from behind a leading setting can read as plainly harmless
    once the setting is gone; the core still runs only inside the contained
    route the original command was issued, never outside it. A review, a deny,
    a Watch-mode answer, or an allow that carries any other action stands.
    """
    if (
        issued is not None
        and isinstance(response, Mapping)
        and response.get("decision") == "allow"
        and response.get("policy_action", "allow") == "allow"
        and response.get("observe_mode") is not True
    ):
        return issued
    return response
