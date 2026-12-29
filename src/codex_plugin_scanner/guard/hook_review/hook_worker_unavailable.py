"""Deterministic responses when the resident cannot identify a hook event.

Structured-output helpers in this module are outage-only adapters. The normal
structured-output decision is made by the Rust edge from its authenticated
direct-lane binding.
"""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from time import monotonic
from typing import TYPE_CHECKING

from ..native_hook_availability import offline_availability, offline_event_name, standalone_unavailable_event
from ..native_hook_render import native_render_cli, native_unavailable_event_response
from ..native_resident_client import native_resident_client_failure_code
from ..runtime_health.reason_codes import record_reason, stable_code

if TYPE_CHECKING:
    from .hook_worker import HookWorker

MEDIATION_FIELD = "structured_content_mediation"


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


def note_unanswered(reason_code: str, deadline: float | None) -> None:
    """Log why a hook got no decision. The person and the agent only read "could not check"."""

    parts = [f"code={stable_code(reason_code) or 'unlisted'}"]
    if failure := stable_code(native_resident_client_failure_code()):
        parts.append(f"failure={failure}")
    parts.append(f"late={'yes' if deadline is not None and monotonic() >= deadline else 'no'}")
    record_reason("native_hook_unanswered", " ".join(parts))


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

    note_unanswered("native_hook_event_unidentified", deadline)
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
    if native is None:
        native = _standalone_outage(payload, harness, deadline)
    event = native.get("event_name") if native else None
    response = native.get("response") if native else None
    plan = offline_availability()
    expired = deadline is not None and monotonic() >= deadline
    if not isinstance(event, str) or not isinstance(response, dict):
        from .hook_fail_closed import fail_closed_response

        native = None
        event = offline_event_name(payload, worker=True)
        host = harness.strip().lower().replace("_", "-")
        reply = plan["permission"].get(event, {}).get(host)
        if isinstance(reply, dict):
            return deepcopy(reply)
        response = fail_closed_response(
            harness=harness,
            event_name=event,
            reason_code=unavailable_event_code(event),
            reason=plan["reason"],
            missing_worker=expired,
        )

    # Rust orders each recorded group by absent, false and true pending stamps.
    stamps = native or {}
    pending = stamps.get("post_tool_activity_pending")
    pending_slot = 1 + int(pending) if isinstance(pending, bool) else 0
    index = 3 * int(stamps.get("activity_recorded") is True) + pending_slot
    routes = plan["outage_activity"]
    if routes.get(event, routes["*"])[index]:
        worker._record_post_tool_activity(harness=harness, payload=payload, event=event)
    delivery = current_outage_response(stamps, event_name=event, deadline=deadline)
    if delivery is not None:
        return delivery
    if native is None and (expired or not withholds_structured_destination(harness=harness, event_name=event)):
        return response
    return worker._apply_structured_unavailable_overlay(
        response,
        harness=harness,
        event_name=event,
        guard_home=guard_home,
        workspace=workspace,
        deadline=deadline,
        projection=stamps.get("structured_outage"),
    )
