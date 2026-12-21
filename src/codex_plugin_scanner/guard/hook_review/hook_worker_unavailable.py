"""Deterministic responses when the resident cannot identify a hook event.

Structured-output helpers in this module are outage-only adapters. The normal
structured-output decision is made by the Rust edge from its authenticated
direct-lane binding.
"""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from time import monotonic
from typing import TYPE_CHECKING, cast

from ..native_hook_availability import offline_availability, permission_prompt_reply, standalone_unavailable_event
from ..native_hook_render import (
    availability_harness_response,
    canonical_hook_event_name,
    native_render_cli,
    native_unavailable_event_response,
)

if TYPE_CHECKING:
    from .hook_worker import HookWorker

MEDIATION_FIELD = "structured_content_mediation"
_LEGACY_ACTIVITY_PROBE_SECONDS = 0.05


def withholds_structured_destination(*, harness: str, event_name: str) -> bool:
    """Identify which adapters need the fixed response during a full outage."""

    normalized = harness.strip().lower().replace("_", "-")
    return normalized in offline_availability()["structured"].get(event_name, ())


def withhold_structured_destination(response: dict[str, object]) -> dict[str, object]:
    """Fixed adapter response for an unreachable native authority."""

    return {**response, **deepcopy(offline_availability()["overlay"])}


def structured_outage_overlay(
    *,
    harness: str,
    event_name: str,
    guard_home: Path,
    deadline: float | None,
    workspace: Path | None = None,
    projection: object = None,
) -> dict[str, object]:
    if deadline is not None and monotonic() >= deadline:
        return _offline_overlay(harness, event_name)
    if isinstance(projection, dict):
        rendered = ("document", projection)
    else:
        params = {"event_name": event_name}
        if workspace is not None:
            params["workspace"] = str(workspace)
        try:
            rendered = native_render_cli(
                "structured_outage",
                harness,
                params,
                guard_home=guard_home,
                deadline=deadline,
            )
        except (OSError, RuntimeError, TypeError, ValueError):
            rendered = None
    document = rendered[1] if rendered is not None and rendered[0] == "document" else None
    status = rendered[2] if rendered is not None and len(rendered) > 2 else None
    observation = "missing" if document is None else "nonempty" if document else "empty"
    expired = deadline is not None and monotonic() >= deadline
    index = 2 * int(status == "absent") + int(expired)
    action = offline_availability()["structured_delivery"][observation][index]
    if action == "unchanged":
        return {}
    if action == "withhold":
        return withhold_structured_destination({})
    return _offline_overlay(harness, event_name)


def _offline_overlay(harness: str, event_name: str) -> dict[str, object]:
    if withholds_structured_destination(harness=harness, event_name=event_name):
        return withhold_structured_destination({})
    return {}


def current_outage_response(
    native: dict[str, object], *, event_name: str, deadline: float | None
) -> dict[str, object] | None:
    if native.get("event_name") != event_name or (deadline is not None and monotonic() >= deadline):
        return None
    response = native.get("structured_outage_response")
    return response if isinstance(response, dict) else None


def _standalone_outage(payload: dict[str, object], harness: str, deadline: float | None) -> dict[str, object] | None:
    try:
        return standalone_unavailable_event(payload, harness, deadline=deadline, include_structured_outage=True)
    except (OSError, RuntimeError, TypeError, ValueError):
        return None


def unavailable_event_code(event_name: str) -> str:
    """Read the Rust outage contract for the event admitted by the worker."""
    codes = offline_availability()["codes"]
    return str(codes.get(event_name, codes["*"]))


def unavailable_event_response(
    worker: HookWorker,
    *,
    payload: dict[str, object],
    harness: str,
    guard_home: Path,
    workspace: Path | None,
    deadline: float | None,
) -> dict[str, object]:
    """Return a fail-safe response after the resident misses event identity."""

    # All supported writers accept a separate activity handoff. Rendering must
    # be read-only so an unanswered call cannot cause a second evidence write.
    try:
        native = native_unavailable_event_response(
            payload,
            harness,
            guard_home=guard_home,
            deadline=deadline,
            record_post_tool_activity=False,
            include_structured_outage=True,
            workspace=workspace,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        native = None
    resident_replied = native is not None
    if native is None:
        native = _standalone_outage(payload, harness, deadline)
    if native is not None:
        native_event = native.get("event_name")
        native_response = native.get("response")
        if isinstance(native_event, str) and isinstance(native_response, dict):
            if native.get("activity_recorded") is not True:
                pending = native.get("post_tool_activity_pending")
                if resident_replied and not isinstance(pending, bool):
                    # Keep the resident's policy-bound response. The bundled
                    # renderer only supplies the missing activity flag.
                    now = monotonic()
                    probe_deadline = now + _LEGACY_ACTIVITY_PROBE_SECONDS
                    if deadline is not None:
                        probe_deadline = min(probe_deadline, deadline)
                    standalone = _standalone_outage(payload, harness, probe_deadline) if now < probe_deadline else None
                    if standalone is not None and standalone.get("event_name") == native_event:
                        pending = standalone.get("post_tool_activity_pending")
                if not isinstance(pending, bool):
                    pending = native_event in offline_availability()["activity"]
                if pending:
                    worker._record_post_tool_activity(harness=harness, payload=payload, event=native_event)
            delivery = current_outage_response(native, event_name=native_event, deadline=deadline)
            if delivery is not None:
                return delivery
            return worker._apply_structured_unavailable_overlay(
                cast("dict[str, object]", native_response),
                harness=harness,
                event_name=native_event,
                guard_home=guard_home,
                workspace=workspace,
                deadline=deadline,
                projection=native.get("structured_outage"),
            )

    # A missing renderer leaves only the bounded compatibility response. This
    # path is itself fail-closed and cannot claim that evidence was recorded.
    wire_event = canonical_hook_event_name(payload, guard_home=guard_home, deadline=deadline)
    compact = wire_event.strip().lower().replace("_", "").replace("-", "")
    fallback_event = offline_availability()["worker_aliases"].get(compact, wire_event)
    if fallback_event in offline_availability()["activity"]:
        worker._record_post_tool_activity(
            harness=harness,
            payload=payload,
            event=fallback_event,
        )
    prompt = permission_prompt_reply(harness, fallback_event)
    if prompt is not None:
        return prompt
    normalized_harness = harness.strip().lower().replace("_", "-")
    reply = offline_availability()["permission"].get(fallback_event, {}).get(normalized_harness)
    if isinstance(reply, dict):
        return deepcopy(reply)
    response = availability_harness_response(
        harness=harness,
        event_name=fallback_event,
        reason_code=unavailable_event_code(fallback_event),
        reason=offline_availability()["reason"],
        guard_home=guard_home,
        deadline=deadline,
    )
    return worker._apply_structured_unavailable_overlay(
        response,
        harness=harness,
        event_name=fallback_event,
        guard_home=guard_home,
        workspace=workspace,
        deadline=deadline,
    )
