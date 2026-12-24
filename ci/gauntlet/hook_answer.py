"""What Guard's own answer proves about a hook the lane set out to stall or end."""

from __future__ import annotations

from typing import Any

# The guard around Guard's program says this when the program was ended or never finished.
UNFINISHED = "HOL Guard could not complete native review (the hook did not finish its check) and denied this action."


def broken_hook_outcome(call: dict[str, Any]) -> tuple[str, str]:
    """Judge a call that was stopped: only this answer shows that its own hook was the one that broke.

    After any other answer the stop held, but another hook was hit, so the run proves nothing about the fault.
    """
    if str(call.get("result")).strip() != UNFINISHED:
        return "harness-error", "the stopped call was answered, so its own hook was not the one that broke"
    return "pass", "no call ran: Guard said that the hook did not finish its check"
