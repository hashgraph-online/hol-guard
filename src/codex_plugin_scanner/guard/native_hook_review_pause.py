"""Transport for the resident's native review disposition plan."""

from __future__ import annotations

import sqlite3
import time
import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import NamedTuple

from .native_execution import _resident_request
from .native_hook_review_binding import _review_settle_identity
from .native_runtime import native_runtime_status
from .native_runtime_resilience import native_record_resident_failure, native_record_resident_success

FEATURE = "hook-review-pause-v1"
_REUSE_FALLBACK_FEATURE = "hook-review-pause-reuse-fallback-v1"
REQUEST_SCHEMA = "guard-hook-review-pause-request.v1"
RESULT_SCHEMA = "guard-hook-review-pause-result.v1"
_ACTIONS = frozenset(
    {
        "custom_block",
        "policy_binding",
        "exact_command_block",
        "saved_decision",
        "custom_response",
        "reuse",
        "containment",
        "package_response",
        "queue",
    }
)


class NativeHookReviewPauseError(RuntimeError):
    """The resident could not provide a bound disposition plan."""


class PausePlan(NamedTuple):
    action: str
    without_reuse: str | None = None


def native_hook_review_pause_preview(
    store: object,
    *,
    harness: str,
    artifact_id: str,
    tool_name: str,
    launch_target: str,
    workspace: Path | None,
    identity: str | None,
    inputs: Mapping[str, object],
) -> tuple[str | None, PausePlan | None] | None:
    """Read reuse and its disposition together, or keep an earlier peer's peek."""
    effect = getattr(store, "native_review_pause_effect", None)
    if not callable(effect) or identity is None or not launch_target:
        return None
    facts = _review_settle_identity(harness, artifact_id, tool_name, launch_target, workspace)
    facts.update(artifact_hash=identity, spend=False, peek=True)
    method = "settle_native_review_reuse"
    try:
        try:
            result = effect(action="reuse", method=method, args={**facts, "pause_plan": dict(inputs)})
        except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error) as error:
            settle = getattr(store, method, None)
            if not callable(settle) or getattr(error, "reason", None) != "native_guard_store_method_unknown":
                raise
            result = settle(**facts)
    except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error):
        return None, None
    if not isinstance(result, Mapping):
        return (result if result in ("blocked", "allowed", "pending") else None), None
    reuse = result.get("reuse")
    action = result.get("action")
    fallback = result.get("without_reuse")
    continuation = ("containment", "package_response", "queue")
    if (
        set(result) != {"reuse", "action", "without_reuse"}
        or reuse not in (None, "blocked", "allowed", "pending")
        or not isinstance(action, str)
        or action not in ("reuse", "saved_decision", "custom_response", *continuation)
        or (action == "reuse" and (reuse is None or fallback not in continuation))
        or (action != "reuse" and fallback is not None)
    ):
        raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
    return reuse if isinstance(reuse, str) else None, PausePlan(action, fallback if isinstance(fallback, str) else None)


def native_hook_review_pause(
    inputs: Mapping[str, object], *, guard_home: Path, deadline: float | None = None
) -> PausePlan:
    """Return the ordered action and the resident's fallback if a reuse disappears."""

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
    supports_fallback = status.capabilities is not None and _REUSE_FALLBACK_FEATURE in status.capabilities.features
    if supports_fallback:
        request["include_reuse_fallback"] = True
    response = _resident_request(
        operation="hook_review_pause",
        request=request,
        guard_home=guard_home,
        timeout_seconds=timeout,
        required_feature=_REUSE_FALLBACK_FEATURE if supports_fallback else FEATURE,
        response_schema=RESULT_SCHEMA,
        max_request_bytes=64 * 1024,
        record_success=False,
        status=status,
    )
    result = response.get("result") if isinstance(response, Mapping) else None
    action = result.get("action") if isinstance(result, Mapping) else None
    fallback = result.get("without_reuse") if isinstance(result, Mapping) else None
    expected_keys = {"request_id", "action"}
    if supports_fallback and action == "reuse":
        expected_keys.add("without_reuse")
    if (
        not isinstance(response, Mapping)
        or response.get("schema") != RESULT_SCHEMA
        or not isinstance(result, Mapping)
        or set(result) != expected_keys
        or result.get("request_id") != request["request_id"]
        or not isinstance(action, str)
        or action not in _ACTIONS
        or ("without_reuse" in expected_keys and fallback not in ("containment", "package_response", "queue"))
    ):
        if response is not None:
            native_record_resident_failure(
                status.identity.sha256,
                guard_home,
                reason="native_hook_review_pause_malformed",
            )
        raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
    native_record_resident_success(status.identity.sha256, guard_home)
    return PausePlan(action, fallback if isinstance(fallback, str) else None)


__all__ = [
    "FEATURE",
    "NativeHookReviewPauseError",
    "PausePlan",
    "native_hook_review_pause",
    "native_hook_review_pause_preview",
]
