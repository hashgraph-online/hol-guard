"""Transport for the Rust direct-hook authority."""

from __future__ import annotations

import time
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING

from .native_execution import _resident_request
from .native_hook_availability import offline_availability
from .native_resident_client import native_resident_client_failure_code, record_native_resident_client_failure_code
from .native_runtime import native_runtime_status
from .native_runtime_resilience import native_record_resident_failure, native_record_resident_success
from .native_stdio import NestedExchange, driver_exchange
from .resident_evidence_edge import PostToolEvidenceAttempt

if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import TypedDict

    from .hook_review.hook_worker_native import _HookWorkerNativeHost

    class _ResidentSendOptions(TypedDict, total=False):
        on_send: Callable[[], None]


_DIRECT = offline_availability()["resident_transport"]["direct"]
HOOK_DIRECT_FEATURE: str = _DIRECT["feature"]
HOOK_DIRECT_DEADLINE_AT_FEATURE: str = _DIRECT["optional"]["deadline_at_unix_micros"][0]


def _direct_answer(edge: object, harness: str, payload: Mapping[str, object]) -> dict[str, object] | None:
    from .native_hook_edge_envelope import edge_projection

    if not isinstance(edge, Mapping):
        return None
    result = edge_projection({"check_direct": dict(edge), "harness": harness, "routing": _routing(payload)}, None, None)
    return dict(edge) if result.get("valid") is True else None


def _routing(payload: Mapping[str, object]) -> dict[str, object]:
    keys = (*offline_availability()["event_fields"], "cursor_route_probe", "cursor_source_hook_event", "tool_name")
    return {key: payload[key] for key in keys if key in payload and isinstance(payload[key], (str, bool))}


# A caller on the hook's clock moves on to the daemon after this long.
DIRECT_ANSWER_SECONDS = float(_DIRECT["timeout_ms"]) / 1000


def native_hook_direct(
    *,
    harness: str,
    guard_home: Path,
    payload: Mapping[str, object],
    workspace: Path | None,
    home_dir: Path | None,
    deadline: float | None,
    emergency_safe_only: bool = False,
    lifecycle_only: bool = False,
    via_daemon: bool = False,
    post_tool_evidence: PostToolEvidenceAttempt | None = None,
    on_uncertain: Callable[[], None] | None = None,
    answer_seconds: float = DIRECT_ANSWER_SECONDS,
    on_ask: Callable[[], None] | None = None,
    nested: NestedExchange | None = None,
) -> dict[str, object] | None:
    """Ask Rust to answer or defer one direct hook request.

    ``answer_seconds`` is the longest the resident gets, within ``deadline``.
    ``on_ask`` runs as that time starts, after the runtime was checked.
    """

    status = native_runtime_status(deadline_monotonic=deadline)
    identity = status.identity
    if identity is None:
        return None
    now = time.monotonic()
    limit = min(deadline, now + answer_seconds) if deadline is not None else now + answer_seconds
    if limit <= now:
        return None
    features = getattr(getattr(status, "capabilities", None), "features", ())
    facts: dict[str, object] = {
        "direct": {
            "harness": harness,
            "features": list(features),
            "track": on_uncertain is not None,
            "evidence": post_tool_evidence is not None,
            "lifecycle_only": lifecycle_only,
            "via_daemon": via_daemon,
            "deadline_at_unix_micros": time.time_ns() // 1000 + int((limit - now) * 1_000_000),
            "routing": _routing(payload),
        }
    }
    attempted = False
    response: dict[str, object] | None = None

    def mark_sent() -> None:
        nonlocal attempted
        record_native_resident_client_failure_code(None)
        attempted = True

    def send(step: dict[str, object]) -> dict[str, object] | None:
        nonlocal response
        remaining = limit - time.monotonic()
        fields = step.get("fields")
        if remaining <= 0 or step.get("op") != "send" or not isinstance(fields, dict):
            return None
        request: dict[str, object] = {
            **fields,
            "harness": harness,
            "guard_home": str(guard_home),
            "home_dir": str(home_dir) if home_dir is not None else None,
            "workspace": str(workspace) if workspace is not None else None,
            "deadline_budget_ms": max(1, int(remaining * 1000)),
            "emergency_safe_only": emergency_safe_only,
            "payload": dict(payload),
        }
        options: _ResidentSendOptions = {"on_send": mark_sent} if step["track"] else {}
        if on_ask is not None:
            on_ask()
        try:
            response = _resident_request(
                operation="hook_direct",
                request=request,
                guard_home=guard_home,
                timeout_seconds=remaining,
                required_feature=HOOK_DIRECT_FEATURE,
                record_success=False,
                status=status,
                **options,
            )
        except (OSError, RuntimeError, TypeError, ValueError):
            response = None
        return {"ok": True, "sent": attempted, "response": response, "failure": native_resident_client_failure_code()}

    result = None
    try:
        result = driver_exchange(_DRIVER, limit, facts, send, status=status, nested=nested)
    finally:
        if not isinstance(result, dict) and attempted:
            if on_uncertain is not None:
                on_uncertain()
            if post_tool_evidence is not None:
                post_tool_evidence.mark_uncertain()
    if not isinstance(result, dict):
        return None
    if result.get("uncertain") and on_uncertain is not None:
        on_uncertain()
    if result.get("evidence") and post_tool_evidence is not None:
        post_tool_evidence.mark_uncertain()
    if result.get("healthy"):
        native_record_resident_success(identity.sha256, guard_home)
        if result.get("answered") and isinstance(response, dict) and isinstance(edge := response.get("edge"), dict):
            if isinstance(edge.get("transition_hook_observation"), dict):
                if not isinstance(rendered := result.get("rendered"), dict):
                    raise ValueError("native_hook_edge_invalid_response")
                return {**edge, "harness_response": rendered}
            return edge
        if isinstance(deferred := result.get("deferred"), dict):
            return deferred
    elif result.get("invalid"):
        native_record_resident_failure(identity.sha256, guard_home, reason="native_hook_direct_schema")
    return None


def direct_response(edge: dict[str, object] | None) -> dict[str, object] | None:
    if edge is None or edge.get("outcome") == _DIRECT["defer"]:
        return None
    rendered = edge.get("harness_response")
    return rendered if isinstance(rendered, dict) else None


_DRIVER = {
    "feature": "worker-delivery-v13",
    "command": ["worker-delivery", "--stdio"],
    "max_frame": 8 * 1024 * 1024,
    "reply_limit": 8 * 1024 * 1024,
    "request": "request",
    "result": "result",
    "nested_ops": ("edge", "direct", "approval"),
    "nested_result": "selected",
}


def dispatch_native_review(
    worker: _HookWorkerNativeHost,
    *,
    payload: dict[str, object],
    harness: str,
    event_name: str,
    default_harness: str,
    home_dir: Path,
    guard_home: Path,
    workspace: Path | None,
    deadline: float | None,
    policy_snapshot: Mapping[str, object] | None,
    recording_only: bool,
    defer_accepted_recording: bool,
    claim_saved_approval: bool,
    post_tool_evidence: PostToolEvidenceAttempt | None = None,
    nested: NestedExchange | None = None,
    operation: Mapping[str, object] | None = None,
) -> tuple[dict[str, object] | None, bool]:
    """Forward the driver's next RPC without resubmitting an ambiguous call."""
    from .native_stdio import driver_path, exchange
    from .resident_evidence_dispatch import writer_methods

    def uncertain() -> bool:
        return post_tool_evidence is not None and post_tool_evidence.uncertain

    edge = None

    def send(request: Mapping[str, object], channel: NestedExchange | None = None) -> dict[str, object]:
        nonlocal edge
        if request["op"] == "direct":
            edge = native_hook_direct(
                harness=harness,
                guard_home=guard_home,
                payload=payload,
                workspace=workspace,
                home_dir=home_dir,
                deadline=deadline,
                nested=channel,
                via_daemon=getattr(worker, "daemon_origin", False) is True,
                post_tool_evidence=post_tool_evidence,
            )
            if direct_response(edge) is None:
                edge = None
        elif request["op"] == "edge" and isinstance(options := request.get("options"), dict):
            edge = worker._review_raw_hook_native(
                nested=channel,
                payload=payload,
                harness=harness,
                event=event_name,
                guard_home=guard_home,
                home_dir=home_dir,
                cwd=workspace,
                source_route_harness=default_harness,
                observe_mode=recording_only,
                deadline=deadline,
                policy_snapshot=policy_snapshot,
                post_tool_evidence=post_tool_evidence,
                **options,
            )
        else:
            raise ValueError("invalid dispatch operation")
        return {"ok": True, "answered": edge is not None, "uncertain": uncertain()}

    if operation is not None:
        send(operation, nested)
        return edge, operation["op"] == "direct"
    limit = deadline if deadline is not None else time.monotonic() + 60
    path = driver_path(_DRIVER, limit, native_runtime_status(deadline_monotonic=limit))
    if path is None:
        return None, False
    facts: dict[str, object] = {
        "event": event_name,
        "dispatch_only": True,
        "state": 0,
        "claim": claim_saved_approval,
        "writer": callable(getattr(worker.activity_writer, writer_methods()["pre"], None)),
        "uncertain": uncertain(),
        "deferred": defer_accepted_recording,
    }
    result = exchange(path, limit, _DRIVER, facts, send, propagate_callback_errors=True, nested_responder=send)
    if not isinstance(result, dict) or "direct" not in result:
        return None, False
    return edge, result["direct"] is True


__all__ = [
    "HOOK_DIRECT_DEADLINE_AT_FEATURE",
    "HOOK_DIRECT_FEATURE",
    "direct_response",
    "dispatch_native_review",
    "native_hook_direct",
]
