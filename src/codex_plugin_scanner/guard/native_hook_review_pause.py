"""Transport for the resident's native review disposition plan."""

from __future__ import annotations

import time
import uuid
from collections.abc import Mapping
from pathlib import Path

from .native_execution import _resident_request
from .native_runtime import native_runtime_status
from .native_runtime_resilience import native_record_resident_failure, native_record_resident_success

FEATURE = "hook-review-pause-v1"
REQUEST_SCHEMA = "guard-hook-review-pause-request.v1"
RESULT_SCHEMA = "guard-hook-review-pause-result.v1"
_ACTIONS = frozenset(
    {
        "custom_block",
        "policy_binding",
        "exact_command_block",
        "saved_decision",
        "custom_response",
        "retry",
        "reuse",
        "containment",
        "package_response",
        "queue",
    }
)


class NativeHookReviewPauseError(RuntimeError):
    """The resident could not provide a bound disposition plan."""


def native_hook_review_pause(inputs: Mapping[str, object], *, guard_home: Path, deadline: float | None = None) -> str:
    """Return the resident's ordered action, or fail closed."""

    request = {
        "schema": REQUEST_SCHEMA,
        "request_id": f"hook-review-pause-{uuid.uuid4().hex}",
        **dict(inputs),
    }
    timeout = 1.0 if deadline is None else min(1.0, deadline - time.monotonic())
    if timeout <= 0:
        raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
    status = native_runtime_status(deadline_monotonic=deadline)
    if status.identity is None:
        raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
    response = _resident_request(
        operation="hook_review_pause",
        request=request,
        guard_home=guard_home,
        timeout_seconds=timeout,
        required_feature=FEATURE,
        response_schema=RESULT_SCHEMA,
        max_request_bytes=64 * 1024,
        record_success=False,
        status=status,
    )
    result = response.get("result") if isinstance(response, Mapping) else None
    action = result.get("action") if isinstance(result, Mapping) else None
    if (
        not isinstance(response, Mapping)
        or response.get("schema") != RESULT_SCHEMA
        or not isinstance(result, Mapping)
        or set(result) != {"request_id", "action"}
        or result.get("request_id") != request["request_id"]
        or not isinstance(action, str)
        or action not in _ACTIONS
    ):
        if response is not None:
            native_record_resident_failure(
                status.identity.sha256,
                guard_home,
                reason="native_hook_review_pause_malformed",
            )
        raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
    native_record_resident_success(status.identity.sha256, guard_home)
    return action


__all__ = ["FEATURE", "NativeHookReviewPauseError", "native_hook_review_pause"]
