"""Settle the live native decision a contained run re-asks for."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping

from ..native_hook_availability import offline_availability

AUTHORITY = offline_availability()["contained_authority"]
CONTAINED_DIRECT_ANSWER_SECONDS: float = AUTHORITY["answer_ms"] / 1000


def authority_unavailable(response: object) -> bool:
    """Whether the runtime failed to decide rather than deciding against the run."""
    code = response.get("reason_code") if isinstance(response, Mapping) else None
    return isinstance(code, str) and code in AUTHORITY["unavailable"]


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
    for delay in AUTHORITY["retries_ms"]:
        if not authority_unavailable(response) or time.monotonic() - started > AUTHORITY["within_ms"] / 1000:
            break
        wait(delay / 1000)
        started = time.monotonic()
        response = authorize(payload)
    return response
