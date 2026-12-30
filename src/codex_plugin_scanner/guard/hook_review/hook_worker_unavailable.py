"""Deterministic responses when the resident cannot identify a hook event.

Structured-output helpers in this module are outage-only adapters. The normal
structured-output decision is made by the Rust edge from its authenticated
direct-lane binding.
"""

from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from pathlib import Path
from time import monotonic
from typing import TYPE_CHECKING

from ..native_hook_availability import (
    _same_field,
    canonical_harness,
    offline_availability,
    offline_event_name,
    projected_route,
    standalone_unavailable_event,
)
from ..native_hook_render import native_render_cli, native_unavailable_event_response
from ..native_resident_client import native_resident_client_failure_code
from ..resident_evidence_edge import PostToolEvidenceAttempt
from ..runtime_health.reason_codes import record_reason, stable_code

if TYPE_CHECKING:
    from .hook_worker import HookWorker
    from .hook_worker_native import _HookWorkerNativeHost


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
    action = projected_route(
        offline_availability()["outage_delivery"]["structured"]["overlay"],
        {"status": status},
        {
            "$nonempty": bool(document),
            "$empty_object": isinstance(document, dict) and not document,
            "$expired": deadline is not None and monotonic() >= deadline,
        },
    )
    return _offline_overlay(harness, event_name, action)


def _offline_overlay(harness: str, event_name: str, action: str | None = None) -> dict[str, object]:
    spec = offline_availability()["outage_delivery"]["structured"]
    documents = spec["documents"]
    if action not in documents:
        offline = spec["offline"]
        action = offline.get(event_name, {}).get(canonical_harness(harness), spec["default"])
    return deepcopy(documents[action])


def deliver_outage(
    worker: HookWorker | _HookWorkerNativeHost,
    native: dict[str, object],
    response: dict[str, object],
    *,
    harness: str,
    event_name: str,
    guard_home: Path,
    workspace: Path | None,
    deadline: float | None,
    original: bool = True,
    probe: bool = True,
) -> dict[str, object]:
    """Bind the Rust delivery to the settled response before exposing it to the harness."""
    contract = offline_availability()
    spec = contract["outage_delivery"]["structured"]
    projection = native.get(spec["projection"])
    delivery = native.get(spec["delivery"])
    bound = (
        isinstance(delivery, dict)
        and isinstance(projection, dict)
        and any(_same_field(projection, allowed) for allowed in spec["documents"].values())
        and _same_field(delivery, {**response, **projection})
    )
    context = {
        "$probe": probe,
        "$original": original and native.get("event_name") == event_name,
        "$current": deadline is None or monotonic() < deadline,
        "$complete": spec["delivery"] in native,
        "$bound": bound,
    }
    action = projected_route(spec["route"], native, context)
    if action == "base":
        return response
    if action == "deliver" and isinstance(delivery, dict):
        return delivery
    if action == "overlay":
        return worker._apply_structured_unavailable_overlay(
            response,
            harness=harness,
            event_name=event_name,
            guard_home=guard_home,
            workspace=workspace,
            deadline=deadline,
            projection=projection,
        )
    return {**response, **_offline_overlay(harness, event_name)}


def render_outage(
    *,
    resident: Callable[[], dict[str, object] | None],
    standalone: Callable[[], dict[str, object] | None],
    expected_event: str,
) -> dict[str, object]:
    """Run the packaged read-only attempts. Never reuse another event's verdict or evidence."""
    renderers = {"resident": resident, "standalone": standalone}
    protocol = offline_availability()["outage_protocol"]
    expected = protocol["event_overrides"].get(expected_event, expected_event)
    for name in protocol["renderers"]:
        try:
            reply = renderers[name]()
        except (OSError, RuntimeError, TypeError, ValueError):
            reply = None
        document = reply if isinstance(reply, dict) else {}
        event = document.get("event_name")
        facts = {
            "$identified": "event_name" in document,
            "$response": isinstance(document.get("response"), dict),
            "$matches": isinstance(event, str) and bool(event) and event == expected,
        }
        action = projected_route(protocol["reply"], {}, facts)
        if action == "accept":
            return document
        if action != "retry":
            break
    return {}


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
    post_tool_evidence: PostToolEvidenceAttempt | None = None,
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
    worker_event = offline_event_name(payload, worker=True)
    stamps = render_outage(
        expected_event=worker_event,
        resident=lambda: native_unavailable_event_response(
            payload,
            harness,
            guard_home=guard_home,
            deadline=deadline,
            record_post_tool_activity=False,
            include_structured_outage=True,
            workspace=workspace,
        ),
        standalone=lambda: standalone_unavailable_event(
            payload, harness, deadline=deadline, include_structured_outage=True
        ),
    )
    event = stamps.get("event_name")
    response = stamps.get("response")
    probe = True
    if not isinstance(event, str) or not isinstance(response, dict):
        from .hook_fail_closed import offline_worker_delivery

        event = worker_event
        response, probe = offline_worker_delivery(
            harness, event, expired=deadline is not None and monotonic() >= deadline
        )

    attempt = post_tool_evidence or PostToolEvidenceAttempt()
    if attempt.claim_outage_activity(event, stamps):
        worker._record_post_tool_activity(harness=harness, payload=payload, event=event)
    return deliver_outage(
        worker,
        stamps,
        response,
        harness=harness,
        event_name=event,
        guard_home=guard_home,
        workspace=workspace,
        deadline=deadline,
        probe=probe,
    )
