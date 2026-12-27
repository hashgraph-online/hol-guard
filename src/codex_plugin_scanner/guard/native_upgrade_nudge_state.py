"""Thin client for the native upgrade-nudge bookkeeping.

The runtime owns the saved ``guard_upgrade_nudge_state`` row: whether the
day's one nudge already showed, how many impressions the install has used,
and whether the developer dismissed the offers for good. This module only
spawns the runtime and returns its answer — no nudge decision lives here.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

UPGRADE_NUDGE_STATE_COMMAND = "upgrade-nudge-state"
UPGRADE_NUDGE_STATE_FEATURE = "native-upgrade-nudge-state-v1"
UPGRADE_NUDGE_STATE_SCHEMA = "upgrade-nudge-state.v1"
UPGRADE_NUDGE_STATE_TIMEOUT_SECONDS = 10.0
UPGRADE_NUDGE_STATE_OUTPUT_LIMIT_BYTES = 64 * 1024


class UpgradeNudgeStateError(RuntimeError):
    """The runtime gave no answer, or refused the request."""

    def __init__(self, code: str = "upgrade_nudge_state_unavailable") -> None:
        super().__init__(code)
        self.code = code


def native_upgrade_nudge_state(guard_home: Path, op: str, *, now: str, **fields: object) -> object:
    """Run one bookkeeping step and return its result.

    Raises ``UpgradeNudgeStateError`` when no capable runtime answers or when
    it refuses; a caller rendering output treats that as "no nudge" so the
    scan itself is never disturbed by its own promotion.
    """
    from .native_runtime import _run_native_process, native_runtime_status

    request = {
        "schema": UPGRADE_NUDGE_STATE_SCHEMA,
        "guard_home": str(guard_home),
        "op": op,
        "now": now,
        **{key: value for key, value in fields.items() if value is not None},
    }
    deadline = time.monotonic() + UPGRADE_NUDGE_STATE_TIMEOUT_SECONDS
    status = native_runtime_status(deadline_monotonic=deadline)
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or UPGRADE_NUDGE_STATE_FEATURE not in status.capabilities.features
    ):
        raise UpgradeNudgeStateError
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise UpgradeNudgeStateError
    try:
        input_text = json.dumps(request, separators=(",", ":"))
    except (TypeError, ValueError) as error:
        raise UpgradeNudgeStateError("upgrade_nudge_state_request_unencodable") from error
    output = _run_native_process(
        status.identity.path,
        (UPGRADE_NUDGE_STATE_COMMAND, "--stdin"),
        input_text=input_text,
        timeout_seconds=remaining,
        output_limit=UPGRADE_NUDGE_STATE_OUTPUT_LIMIT_BYTES,
    )
    if output is None:
        raise UpgradeNudgeStateError
    try:
        response = json.loads(output)
    except ValueError as error:
        raise UpgradeNudgeStateError from error
    if not isinstance(response, dict):
        raise UpgradeNudgeStateError
    if response.get("ok") is not True:
        code = response.get("error")
        raise UpgradeNudgeStateError(code if isinstance(code, str) and code else "upgrade_nudge_state_unavailable")
    return response.get("result")


__all__ = [
    "UPGRADE_NUDGE_STATE_FEATURE",
    "UpgradeNudgeStateError",
    "native_upgrade_nudge_state",
]
