"""Transport for the Rust direct-hook authority."""

from __future__ import annotations

import time
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING

from .native_execution import _resident_request
from .native_hook_availability import offline_availability, offline_event_name, projected_route
from .native_hook_edge import _decode_edge
from .native_resident_client import native_resident_client_failure_code, record_native_resident_client_failure_code
from .native_runtime import native_runtime_status
from .native_runtime_resilience import native_record_resident_failure, native_record_resident_success
from .resident_evidence_edge import PostToolEvidenceAttempt, attempt_plan, evidence_plan

if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import TypedDict

    from .hook_review.hook_worker_native import _HookWorkerNativeHost

    class _EvidenceOptions(TypedDict, total=False):
        post_tool_evidence: PostToolEvidenceAttempt

    class _ResidentSendOptions(TypedDict, total=False):
        on_send: Callable[[], None]


_DIRECT = offline_availability()["resident_transport"]["direct"]
HOOK_DIRECT_FEATURE: str = _DIRECT["feature"]
HOOK_DIRECT_DEADLINE_AT_FEATURE: str = _DIRECT["optional"]["deadline_at_unix_micros"][0]


def _direct_answer(edge: object, harness: str, payload: Mapping[str, object]) -> dict[str, object] | None:
    if not isinstance(edge, Mapping):
        return None
    event = offline_event_name(payload, worker=True)
    if edge.keys() != {"harness_response"}:
        if edge.get("event_name") != event or edge.get("harness") != harness:
            return None
        return _decode_edge(dict(edge))
    rendered = edge["harness_response"]
    if not isinstance(rendered, Mapping):
        return None
    routes = _DIRECT["compact"].get(event)
    if routes is not None:
        tool = payload.get("tool_name")
        stamps = {**payload, "tool_name": tool.strip().lower()} if isinstance(tool, str) else payload
        if projected_route(routes.get(harness), stamps, {}) != "compact":
            return None
    return {"harness_response": {str(key): value for key, value in rendered.items()}}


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
) -> dict[str, object] | None:
    """Ask Rust to answer or defer one direct hook request.

    ``answer_seconds`` is the longest the resident gets, within ``deadline``.
    ``on_ask`` runs as that time starts, after the runtime was checked.
    """

    status = native_runtime_status(deadline_monotonic=deadline)
    if status.identity is None:
        return None
    timeout_seconds = answer_seconds if deadline is None else min(answer_seconds, deadline - time.monotonic())
    if timeout_seconds <= 0:
        return None
    deadline_at_unix_micros = time.time_ns() // 1_000 + int(timeout_seconds * 1_000_000)
    request: dict[str, object] = {
        "harness": harness,
        "guard_home": str(guard_home),
        "home_dir": str(home_dir) if home_dir is not None else None,
        "workspace": str(workspace) if workspace is not None else None,
        "deadline_budget_ms": max(1, int(timeout_seconds * 1000)),
        "emergency_safe_only": emergency_safe_only,
        "payload": dict(payload),
    }
    capabilities = getattr(status, "capabilities", None)
    features = getattr(capabilities, "features", ())
    optional = {
        "deadline_at_unix_micros": deadline_at_unix_micros,
        "include_worker_route": True,
        "include_worker_continuation": True,
        "lifecycle_only": lifecycle_only,
        "via_daemon": via_daemon,
    }
    for field, requires in _DIRECT["optional"].items():
        if optional[field] and all(feature in features for feature in requires):
            request[field] = optional[field]
    attempted = False

    def mark_sent() -> None:
        nonlocal attempted
        record_native_resident_client_failure_code(None)
        attempted = True

    def lost_reply() -> None:
        if on_uncertain is not None:
            on_uncertain()
        if post_tool_evidence is not None and attempt_plan()["feature"] in features:
            post_tool_evidence.mark_uncertain()

    record_attempt = on_uncertain is not None or (
        post_tool_evidence is not None and attempt_plan()["feature"] in features
    )
    send_options: _ResidentSendOptions = {"on_send": mark_sent} if record_attempt else {}
    if on_ask is not None:
        on_ask()
    try:
        response = _resident_request(
            operation="hook_direct",
            request=request,
            guard_home=guard_home,
            timeout_seconds=timeout_seconds,
            required_feature=HOOK_DIRECT_FEATURE,
            record_success=False,
            status=status,
            **send_options,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        response = None
    if not isinstance(response, Mapping):
        if attempted and native_resident_client_failure_code() not in attempt_plan()["before_send"]:
            lost_reply()
        return None
    outcome = response.get("outcome")
    if outcome == _DIRECT["defer"]:
        native_record_resident_success(status.identity.sha256, guard_home)
        deferred: dict[str, object] = {"outcome": outcome, "reason": response.get("reason")}
        if isinstance(worker_route := response.get("worker_route"), str):
            deferred["worker_route"] = worker_route
        if (
            attempted
            and on_uncertain is not None
            and attempt_plan()["defer_uncertain"][int(request.get("include_worker_continuation") is True)][
                int("worker_route" in deferred)
            ]
        ):
            # Older residents cannot distinguish early deferral from a
            # transaction that reached the store.
            on_uncertain()
        return deferred
    if outcome == _DIRECT["answer"]:
        decoded = _direct_answer(response.get("edge"), harness, payload)
        if decoded is not None:
            native_record_resident_success(status.identity.sha256, guard_home)
            return decoded
    native_record_resident_failure(status.identity.sha256, guard_home, reason="native_hook_direct_schema")
    if attempted:
        lost_reply()
    return None


def direct_response(edge: dict[str, object] | None) -> dict[str, object] | None:
    if edge is None or edge.get("outcome") == _DIRECT["defer"]:
        return None
    rendered = edge.get("harness_response")
    return rendered if isinstance(rendered, dict) else None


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
) -> tuple[dict[str, object] | None, bool]:
    """Execute only the calls ordered by the native plan for this attempt."""
    options: _EvidenceOptions = {"post_tool_evidence": post_tool_evidence} if post_tool_evidence is not None else {}
    from .resident_evidence_dispatch import writer_methods

    plan = evidence_plan(event_name)
    lost = post_tool_evidence is not None and post_tool_evidence.uncertain
    for operation in plan["dispatch"][int(lost)][int(claim_saved_approval)]:
        if operation == "direct":
            edge = native_hook_direct(
                harness=harness,
                guard_home=guard_home,
                payload=payload,
                workspace=workspace,
                home_dir=home_dir,
                deadline=deadline,
                via_daemon=getattr(worker, "daemon_origin", False) is True,
                **options,
            )
            if direct_response(edge) is not None:
                return edge, True
        elif operation == "edge":
            # Re-read the attempt after dispatch. A lost reply suppresses
            # writes even if the preceding call started with a clean cursor.
            lost = post_tool_evidence is not None and post_tool_evidence.uncertain
            writer = callable(getattr(worker.activity_writer, writer_methods()["pre"], None))
            request = plan["request"][int(lost)][int(defer_accepted_recording)][int(writer)]
            return worker._review_raw_hook_native(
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
                **_DIRECT["fallback"],
                **request,
                **options,
            ), False
        else:
            break
    return None, False


__all__ = [
    "HOOK_DIRECT_DEADLINE_AT_FEATURE",
    "HOOK_DIRECT_FEATURE",
    "direct_response",
    "dispatch_native_review",
    "native_hook_direct",
]
