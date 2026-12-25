"""Transport for the Rust direct-hook authority."""

from __future__ import annotations

import time
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, cast

from .native_execution import _resident_request
from .native_hook_edge import _decode_edge
from .native_post_tool_evidence import POST_TOOL_EVIDENCE_ACK_FEATURE, PRE_SEND_REFUSALS, PostToolEvidenceAttempt
from .native_resident_client import native_resident_client_failure_code, record_native_resident_client_failure_code
from .native_runtime import native_runtime_status
from .native_runtime_resilience import native_record_resident_failure, native_record_resident_success

if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import TypedDict

    class _ResidentSendOptions(TypedDict, total=False):
        on_send: Callable[[], None]


HOOK_DIRECT_FEATURE = "hook-direct-v1"
HOOK_DIRECT_DEADLINE_AT_FEATURE = "hook-direct-deadline-at-v1"
_HOOK_WORKER_ROUTE_FEATURE = "hook-worker-route-v1"
_HOOK_WORKER_CONTINUATION_FEATURE = "hook-worker-continuation-v1"
_VIA_DAEMON_FEATURE = "hook-direct-via-daemon-v1"


# A caller on the hook's clock moves on to the daemon after this long.
DIRECT_ANSWER_SECONDS = 0.75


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
    if HOOK_DIRECT_DEADLINE_AT_FEATURE in features:
        request["deadline_at_unix_micros"] = deadline_at_unix_micros
    if _HOOK_WORKER_ROUTE_FEATURE in features:
        request["include_worker_route"] = True
        if _HOOK_WORKER_CONTINUATION_FEATURE in features:
            request["include_worker_continuation"] = True
    if lifecycle_only:
        request["lifecycle_only"] = True
    if via_daemon and _VIA_DAEMON_FEATURE in features:
        request["via_daemon"] = True
    attempted = False

    def mark_sent() -> None:
        nonlocal attempted
        record_native_resident_client_failure_code(None)
        attempted = True

    def lost_reply() -> None:
        if on_uncertain is not None:
            on_uncertain()
        if post_tool_evidence is not None and POST_TOOL_EVIDENCE_ACK_FEATURE in features:
            post_tool_evidence.mark_uncertain()

    record_attempt = on_uncertain is not None or (
        post_tool_evidence is not None and POST_TOOL_EVIDENCE_ACK_FEATURE in features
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
        if attempted and native_resident_client_failure_code() not in PRE_SEND_REFUSALS:
            lost_reply()
        return None
    outcome = response.get("outcome")
    if outcome == "defer":
        native_record_resident_success(status.identity.sha256, guard_home)
        deferred: dict[str, object] = {"outcome": "defer", "reason": response.get("reason")}
        if isinstance(worker_route := response.get("worker_route"), str):
            deferred["worker_route"] = worker_route
        if (
            attempted
            and on_uncertain is not None
            and (not request.get("include_worker_continuation") or "worker_route" not in deferred)
        ):
            # Older residents cannot distinguish early deferral from a
            # transaction that reached the store.
            on_uncertain()
        return deferred
    if outcome == "answer":
        edge = response.get("edge")
        decoded = cast(dict[str, object] | None, _decode_edge(dict(edge))) if isinstance(edge, Mapping) else None
        # Lifecycle answers are intentionally smaller than a review edge. The
        # resident has no tool-review receipt to return, only the rendered
        # harness response.
        if decoded is None and isinstance(edge, Mapping) and set(edge) == {"harness_response"}:
            rendered = edge.get("harness_response")
            if isinstance(rendered, Mapping):
                decoded = cast(
                    dict[str, object],
                    {"harness_response": {str(key): value for key, value in rendered.items()}},
                )
        if decoded is not None:
            native_record_resident_success(status.identity.sha256, guard_home)
            return decoded
    native_record_resident_failure(status.identity.sha256, guard_home, reason="native_hook_direct_schema")
    if attempted:
        lost_reply()
    return None


__all__ = ["HOOK_DIRECT_DEADLINE_AT_FEATURE", "HOOK_DIRECT_FEATURE", "native_hook_direct"]
