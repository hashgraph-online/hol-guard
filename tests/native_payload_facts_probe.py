"""Historical standalone native hook-facts client used only in contract tests."""

from __future__ import annotations

import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from codex_plugin_scanner.guard.native_execution import _resident_request
from codex_plugin_scanner.guard.native_review_payload_facts import native_hook_facts_payload
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from codex_plugin_scanner.guard.native_runtime_resilience import (
    native_record_resident_failure,
    native_record_resident_success,
)

_FEATURE = "hook-payload-facts-v1"
_REQUEST_SCHEMA = "guard-hook-payload-facts-request.v1"
_RESULT_SCHEMA = "guard-hook-payload-facts-result.v1"
_PAYLOAD_FACTS_MAX_REQUEST_BYTES = 6 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class NativePayloadFacts:
    event_name: str
    command_only: bool
    command: str | None
    tool_name: str
    launch_target: str
    artifact_id: str | None = None


def native_hook_facts(
    payload: Mapping[str, object],
    guard_home: Path,
    *,
    deadline: float | None = None,
    harness: str | None = None,
) -> NativePayloadFacts | None:
    """Return resident-normalized payload facts, or ``None`` on native absence."""

    event_payload = native_hook_facts_payload(payload, harness=harness)
    wire: dict[str, object] = {
        "schema": _REQUEST_SCHEMA,
        "request_id": f"hook-payload-facts-{uuid.uuid4().hex}",
        "payload": event_payload,
    }
    try:
        status = native_runtime_status(deadline_monotonic=deadline)
        timeout_seconds = 1.0 if deadline is None else min(1.0, deadline - time.monotonic())
        if timeout_seconds <= 0:
            return None
        response = _resident_request(
            operation="hook_payload_facts",
            request=wire,
            guard_home=guard_home,
            timeout_seconds=timeout_seconds,
            required_feature=_FEATURE,
            response_schema=_RESULT_SCHEMA,
            max_request_bytes=_PAYLOAD_FACTS_MAX_REQUEST_BYTES,
            record_success=False,
            status=status,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        return None
    if response is None:
        return None
    result = response.get("result") if isinstance(response, Mapping) else None
    if not isinstance(result, Mapping):
        if status.identity is not None:
            native_record_resident_failure(
                status.identity.sha256, guard_home, reason="native_hook_payload_facts_result"
            )
        return None
    event = result.get("event_name")
    command_only = result.get("command_only")
    command = result.get("command")
    tool_name = result.get("tool_name")
    launch_target = result.get("launch_target")
    artifact_id = result.get("artifact_id")
    if (
        not isinstance(event, str)
        or not event
        or not isinstance(command_only, bool)
        or (command is not None and not isinstance(command, str))
        or not isinstance(tool_name, str)
        or not tool_name
        or not isinstance(launch_target, str)
        or not launch_target
        or (artifact_id is not None and not isinstance(artifact_id, str))
    ):
        if status.identity is not None:
            native_record_resident_failure(
                status.identity.sha256, guard_home, reason="native_hook_payload_facts_result"
            )
        return None
    if status.identity is not None:
        native_record_resident_success(status.identity.sha256, guard_home)
    return NativePayloadFacts(event, command_only, command, tool_name, launch_target, artifact_id)
