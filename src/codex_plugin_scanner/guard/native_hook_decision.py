"""Bound review responses rendered by the native `hook_decide` operation."""

from __future__ import annotations

import dataclasses
import functools
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .native_execution import _resident_request
from .native_resident_decision import ResidentOperation, resident_decide

HOOK_DECISION_FEATURE = "hook-decision-v1"
# The rendered response a native review shows the agent, silent or paused; a
# resident that predates it rejects the query, and the hook fails closed.
HOOK_DECISION_REVIEW_RESPONSE_FEATURE = "hook-decision-review-response-v1"
_UNAVAILABLE = "native_hook_decision_unavailable"
_INVALID = "native_hook_decision_payload_invalid"
_TIMEOUT_SECONDS = 5.0
_MAX_REQUEST_BYTES = 6 * 1024 * 1024


class NativeHookDecisionError(RuntimeError):
    """No authoritative decision; ``code`` says why, for diagnostics only."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


_OPERATION = ResidentOperation(
    operation="hook_decide",
    feature=HOOK_DECISION_FEATURE,
    prefix="native_hook_decision",
    request_schema="guard-hook-decision-request.v1",
    result_schema="guard-hook-decision-result.v1",
    request_id_prefix="hook-decision",
    timeout_seconds=_TIMEOUT_SECONDS,
    error=NativeHookDecisionError,
)


def native_review_response(
    kind: str, inputs: Mapping[str, object], *, guard_home: Path, deadline: float | None = None
) -> dict[str, Any]:
    """The rendered PreToolUse response a native review shows the agent.

    ``kind`` is ``silent_review_block`` or ``paused_review``. The resident
    composes the reason and the signed review link from ``inputs``; this raises
    ``NativeHookDecisionError`` when it cannot, and the caller fails closed. A
    spent ``deadline`` (``time.monotonic()``) is an outage.
    """

    timeout = _TIMEOUT_SECONDS if deadline is None else min(_TIMEOUT_SECONDS, deadline - time.monotonic())
    if timeout <= 0:
        raise NativeHookDecisionError(_UNAVAILABLE)

    def validate(payload: dict[str, Any]) -> None:
        if set(payload) != {"kind", "response"} or payload["kind"] != kind or not isinstance(payload["response"], dict):
            raise NativeHookDecisionError(_INVALID)

    operation = dataclasses.replace(_OPERATION, feature=HOOK_DECISION_REVIEW_RESPONSE_FEATURE, timeout_seconds=timeout)
    query = {"kind": kind, "inputs": dict(inputs)}
    request = functools.partial(_resident_request, max_request_bytes=_MAX_REQUEST_BYTES)
    return dict(resident_decide(operation, request, query, guard_home, validate)["response"])


__all__ = [
    "HOOK_DECISION_FEATURE",
    "HOOK_DECISION_REVIEW_RESPONSE_FEATURE",
    "NativeHookDecisionError",
    "native_review_response",
]
