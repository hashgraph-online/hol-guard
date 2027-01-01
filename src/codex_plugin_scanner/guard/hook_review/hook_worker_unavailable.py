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
from typing import TYPE_CHECKING, Any

from ..native_hook_availability import (
    canonical_harness,
    offline_availability,
    offline_event_name,
    outage_request,
    projected_route,
)
from ..native_hook_render import native_render_cli, native_unavailable_event_response
from ..native_resident_client import native_resident_client_failure_code
from ..resident_evidence_edge import PostToolEvidenceAttempt
from ..runtime_health.reason_codes import record_reason, stable_code

if TYPE_CHECKING:
    from .hook_worker import HookWorker
    from .hook_worker_native import _HookWorkerNativeHost


def structured_outage_probe(
    harness: str, event: str, guard_home: Path, workspace: Path | None, deadline: float | None
) -> dict[str, object]:
    if deadline is not None and monotonic() >= deadline:
        return {"ok": True, "expired": True}
    params = {"event_name": event}
    if workspace is not None:
        params["workspace"] = str(workspace)
    try:
        result = native_render_cli("structured_outage", harness, params, guard_home=guard_home, deadline=deadline)
    except (OSError, RuntimeError, TypeError, ValueError):
        result = None
    return {
        "ok": True,
        "value": result[1] if result and result[0] == "document" else None,
        "status": result[2] if result and len(result) > 2 else None,
        "expired": deadline is not None and monotonic() >= deadline,
    }


def structured_outage_overlay(
    *,
    harness: str,
    event_name: str,
    guard_home: Path,
    deadline: float | None,
    workspace: Path | None = None,
    projection: object = None,
) -> dict[str, object]:
    if isinstance(projection, dict):
        if deadline is not None and monotonic() >= deadline:
            return _offline_overlay(harness, event_name)
        probe: dict[str, object] = {"value": projection, "expired": False}
    else:
        probe = structured_outage_probe(harness, event_name, guard_home, workspace, deadline)
    document = probe.get("value")
    action = projected_route(
        offline_availability()["outage_delivery"]["structured"]["overlay"],
        {"status": probe.get("status")},
        {
            "$nonempty": bool(document),
            "$empty_object": isinstance(document, dict) and not document,
            "$expired": probe["expired"] is not False,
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
    probe: bool = True,
) -> dict[str, object]:
    """Bind the Rust delivery to the settled response before exposing it to the harness."""
    contract = offline_availability()
    spec = contract["outage_delivery"]["structured"]
    if not probe:
        return response
    if deadline is not None and monotonic() >= deadline:
        return {**response, **_offline_overlay(harness, event_name)}
    delivery = native.get(spec["delivery"])
    if isinstance(delivery, dict) and native.get("event_name") == event_name:
        return delivery
    # Only a completely unavailable driver can leave a live fallback unprobed.
    return worker._apply_structured_unavailable_overlay(
        response, harness=harness, event_name=event_name, guard_home=guard_home, workspace=workspace, deadline=deadline
    )


def render_outage(
    *,
    resident: Callable[[], dict[str, object] | None] | None = None,
    guard_home: Path | None = None,
    workspace: Path | None = None,
    standalone: Callable[[], dict[str, object] | None] | None = None,
    fallback: dict[str, object] | None = None,
    watch_renderer: Callable[[], dict[str, object] | None] | None = None,
    expected_event: str | None,
    attempt: PostToolEvidenceAttempt | None = None,
    deadline: float | None = None,
) -> dict[str, object]:
    """Run the packaged read-only attempts. Never reuse another event's verdict or evidence."""
    from ..native_hook_edge_envelope import edge_projection

    facts: dict[str, object] = {"outage": expected_event}
    if attempt is not None:
        facts["outage_attempt"] = {"$uncertain": attempt.uncertain, "$submitted": attempt.activity_submitted}
    if fallback is not None:
        facts["fallback"] = fallback
        facts["workspace"] = str(workspace) if workspace is not None else None
        if standalone is not None:
            facts["external_standalone"] = True

    def render(step: dict[str, object]) -> dict[str, object]:
        try:
            if step["op"] == "resident" and guard_home is not None:
                params = step.get("params")
                if not isinstance(params, dict):
                    return {"ok": True, "value": None}
                reply = native_unavailable_event_response(
                    str(step["kind"]), str(step["harness"]), guard_home=guard_home, deadline=deadline, **params
                )
                return {"ok": True, "value": reply}
            if step["op"] == "overlay" and guard_home is not None and fallback is not None:
                return structured_outage_probe(
                    str(fallback["harness"]), str(step.get("event", expected_event)), guard_home, workspace, deadline
                )
            renderer = {"resident": resident, "standalone": standalone, "watch": watch_renderer}.get(str(step["op"]))
            reply = renderer() if renderer else None
        except (OSError, RuntimeError, TypeError, ValueError):
            reply = None
        return {"ok": True, "value": reply}

    return edge_projection(facts, None, deadline, render)


def worker_outage(
    payload: dict[str, object],
    harness: str,
    event: str | None,
    guard_home: Path,
    deadline: float | None,
    workspace: Path | None,
    structured: bool,
    watch_continue: bool = False,
    attempt: PostToolEvidenceAttempt | None = None,
    watch_renderer: Callable[[], dict[str, object] | None] | None = None,
    **fields: Any,
) -> dict[str, object]:
    """The native session handles the read-only fallback without another process."""
    fallback = outage_request(payload, watch_continue, **fields)
    fallback.update(harness=harness, include_structured_outage=structured)

    return render_outage(
        attempt=attempt,
        watch_renderer=watch_renderer,
        expected_event=event,
        deadline=deadline,
        fallback=fallback,
        guard_home=guard_home,
        workspace=workspace,
    )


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
    attempt = post_tool_evidence or PostToolEvidenceAttempt()
    result = worker_outage(payload, harness, None, guard_home, deadline, workspace, True, attempt=attempt)
    document = result.get("document")
    stamps = document if isinstance(document, dict) else {}
    event = stamps.get("event_name")
    response = stamps.get("response")
    probe = True
    if not isinstance(event, str) or not isinstance(response, dict):
        from .hook_fail_closed import offline_worker_delivery

        event = offline_event_name(payload, worker=True)
        response, probe = offline_worker_delivery(
            harness, event, expired=deadline is not None and monotonic() >= deadline
        )
        record = attempt.claim_outage_activity(event, {})
    else:
        record = result.get("record") is True
        attempt.observe_edge(False, stamps.get("activity_recorded") is True)
    if record:
        attempt.activity_submitted = True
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
