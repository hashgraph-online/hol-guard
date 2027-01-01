"""Settle the live native decision a contained run re-asks for."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from time import monotonic as transport_clock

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
    from ..native_hook_direct import _DRIVER
    from ..native_stdio import driver_exchange

    started = time.monotonic()
    response = authorize(payload)

    def observation() -> dict[str, object]:
        code = response.get("reason_code") if isinstance(response, Mapping) else None
        return {"reason_code": code if authority_unavailable(response) else None, "elapsed": time.monotonic() - started}

    def ask(step: dict[str, object]) -> dict[str, object] | None:
        nonlocal started, response
        delay = step.get("delay_ms")
        if step.get("op") != "ask" or type(delay) is not int or not authority_unavailable(response):
            return None
        (time.sleep if pause is None else pause)(delay / 1000)
        started = time.monotonic()
        response = authorize(payload)
        return {"ok": True, **observation()}

    if authority_unavailable(response):
        # A lost driver reply never replays a request. Keep the last live answer.
        driver_exchange(
            _DRIVER,
            transport_clock() + 120,
            {"contained": {"phase": "authority", **observation()}},
            ask,
            propagate=True,
        )
    return response
