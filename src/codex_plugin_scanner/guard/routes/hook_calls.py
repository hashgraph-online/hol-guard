"""Library steps the native daemon's hook route calls in the resident library process.

The daemon owns ``POST /v1/hooks/<harness>`` and its readiness route: the
caller check, the deadline, directory trust, the admission scheduler and
every reply. What still lives in the Python library -- the hook worker, its
policy publisher and the audit log -- runs here, in the resident process so
the worker and its caches outlive one hook.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..hook_server_registry import SERVERS as _SERVERS
from ..hook_server_registry import SERVERS_LOCK as _SERVERS_LOCK
from ..library_call_deadline import LIBRARY_CALL_DEADLINE
from ..native_hook_availability import native_runtime_harness_query, offline_availability, projected_route
from ..store import GuardStore
from .codex_live_prepared import apply_store_effects as _codex_live_store_effects

if TYPE_CHECKING:
    from ..hook_review.hook_worker import HookWorker


def _server(store: GuardStore, args: Mapping[str, Any]) -> Any:
    """The resident's daemon state for this Guard home, built on first use."""

    from ..native_daemon_manage import load_guard_daemon_auth_token
    from .request_host import _replay_server_class

    key = str(store.guard_home)
    with _SERVERS_LOCK:
        server = _SERVERS.get(key)
        if server is None:
            port = args.get("port")
            home_dir = args.get("home_dir")
            daemon_pid = args.get("daemon_pid")
            server = _replay_server_class()(
                store,
                port if isinstance(port, int) else 0,
                "127.0.0.1",
                Path(home_dir) if isinstance(home_dir, str) and home_dir else Path.home(),
                load_guard_daemon_auth_token(store.guard_home) or "",
                daemon_pid if isinstance(daemon_pid, int) else None,
                False,
            )
            _SERVERS[key] = server
        return server


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _deadline(args: Mapping[str, Any]) -> float:
    remaining = args.get("remaining_seconds")
    seconds = float(remaining) if isinstance(remaining, (int, float)) and not isinstance(remaining, bool) else 0.0
    return time.monotonic() + max(0.0, seconds)


def _payload(args: Mapping[str, Any]) -> dict[str, object]:
    payload = args.get("payload")
    return dict(payload) if isinstance(payload, dict) else {}


def _review_fail_safe(args: Mapping[str, Any]) -> dict[str, object]:
    plan = offline_availability()["worker_failure"]
    return deepcopy(plan[projected_route(plan["route"], args, {})])


def hook_warm(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    """Builds the resident's hook worker before the first hook needs it."""

    server = _server(store, args)
    _ = server.hook_worker
    return {}


def _workspace_call(
    worker: HookWorker, args: Mapping[str, Any], workspace: Path | None, operation: str
) -> dict[str, object]:
    from ..hook_review.hook_worker import WORKSPACE_POLICY_READINESS_TIMEOUT_SECONDS
    from ..hook_review.hook_worker_readiness import workspace_readiness_step

    protocol = offline_availability()["workspace_steps"]["protocol"]
    plan = protocol[operation]
    route = projected_route(plan["route"], args, {})
    include_proof = projected_route(protocol["proof"], args, {}) == "include"
    deadline = _deadline(args) if plan["caller_deadline"] else None
    if route == "prepare":
        prepared = worker.prepare_workspace_policy(workspace, deadline=deadline)
        return _hook_prepare_refusal(worker) if prepared is None else {}

    limit = time.monotonic() + WORKSPACE_POLICY_READINESS_TIMEOUT_SECONDS
    caller = LIBRARY_CALL_DEADLINE.get()
    expires = min(value for value in (limit, deadline, caller) if value is not None)
    if route == "step":
        step = args.get("workspace_convergence")
        if "refusal" in plan and step == plan["refusal"]:
            return _hook_prepare_refusal(worker)
        observed = workspace_readiness_step(
            worker,
            workspace,
            step,
            deadline=expires,
            include_proof=include_proof,
            allow_late_ready=plan["late_ready"],
            registration_probe=args.get("workspace_registration_probe"),
            registration=args.get("workspace_registration"),
        )
        return _with_failing_time(worker, observed) or dict(plan["empty"])

    if workspace is None:
        return dict(protocol["unprepared"])
    if route == "observe":
        return worker.workspace_readiness_facts(workspace, deadline=expires, include_proof=include_proof)
    prepared = worker.prepare_workspace_policy(
        workspace, deadline=expires, **({"for_readiness": True} if include_proof else {})
    )
    if not isinstance(prepared, dict):
        return dict(protocol["unprepared"])
    binding = prepared.get("direct_lane_proof") if include_proof else None
    return {**protocol["prepared"], **({"direct_lane_proof": binding} if binding is not None else {})}


def hook_prepare(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    """Observe publication for the native daemon, or wait for an older caller."""

    server = _server(store, args)
    workspace = _text(args.get("workspace"))
    return _workspace_call(server.hook_worker, args, Path(workspace) if workspace else None, "prepare")


def _with_failing_time(worker: HookWorker, observed: dict[str, object]) -> dict[str, object]:
    """Tell the daemon when the publisher's latest fault began, so it can tell
    one lasting fault from short ones that recovered in between."""

    read = getattr(getattr(worker, "policy_snapshot_publisher", None), "failing_ms", None)
    failing_ms = read() if observed and callable(read) else None
    return observed if type(failing_ms) is not int else {**observed, "policy_failing_ms": failing_ms}


def _hook_prepare_refusal(worker: HookWorker) -> dict[str, object]:
    from ..hook_review.hook_worker_readiness import publication_failure

    worker.metrics.record_route("native_fail_safe")
    publisher = getattr(worker, "policy_snapshot_publisher", None)
    reply = deepcopy(offline_availability()["workspace_steps"]["protocol"]["failure"])
    reply["fail_safe"]["policy_failure"] = publication_failure(publisher, "refusal")
    return reply


def hook_ready(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    """Readiness: whether the workspace's policy is published within the readiness window."""

    server = _server(store, args)
    workspace = _text(args.get("workspace"))
    protocol = offline_availability()["workspace_steps"]["protocol"]
    if workspace is None:
        return dict(protocol["unprepared"])
    try:
        return _workspace_call(server.hook_worker, args, Path(workspace), "ready")
    except Exception:
        server.diagnostics.record_exception("native_workspace_readiness_failed")
        return dict(protocol["unprepared"])


def hook_review(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    """The hook worker's answer, or the resident-rendered outage response."""

    from contextlib import nullcontext

    from ..hook_review.hook_worker_unavailable import unavailable_event_response
    from ..resident_evidence_edge import PostToolEvidenceAttempt
    from ..sqlite_tuning import sqlite_operation_deadline

    server = _server(store, args)
    deadline = _deadline(args)
    home_dir = _text(args.get("home_dir_effective"))
    guard_home = _text(args.get("guard_home_effective"))
    workspace = _text(args.get("workspace"))
    # A current daemon supplies null when it found no override. Only older
    # daemons omit the field and need the library to interpret the raw query.
    runtime_harness = args.get("runtime_harness")
    if "runtime_harness" not in args and (query := _text(args.get("query"))):
        projected_harness = native_runtime_harness_query(
            query, guard_home=Path(guard_home) if guard_home else store.guard_home, deadline=deadline
        )
        if projected_harness is None or "runtime_harness" not in projected_harness:
            return _review_fail_safe(args)
        runtime_harness = projected_harness["runtime_harness"]
    if runtime_harness is not None and (
        not isinstance(runtime_harness, str) or not runtime_harness or runtime_harness != runtime_harness.strip()
    ):
        return _review_fail_safe(args)
    default_harness = _text(args.get("harness")) or ""
    attempt = PostToolEvidenceAttempt()
    with sqlite_operation_deadline(deadline) if deadline is not None else nullcontext():
        try:
            answer = server.hook_worker.review_http_payload(
                post_tool_evidence=attempt,
                worker_route=_text(args.get("worker_route")),
                payload=_payload(args),
                default_harness=default_harness,
                runtime_harness=runtime_harness,
                home_dir=Path(home_dir) if home_dir else server.home_dir,
                guard_home=Path(guard_home) if guard_home else store.guard_home,
                workspace=Path(workspace) if workspace else None,
                deadline=deadline,
                # The current Rust daemon already projected this event.
                event_name=_text(args.get("event_name")),
                workspace_policy_observed=args.get("workspace_policy_observed") is True,
            )
        except Exception as error:
            server.hook_worker.metrics.record_failure(stage="server", exception_type=type(error).__name__)
            try:
                unavailable = unavailable_event_response(
                    server.hook_worker,
                    post_tool_evidence=attempt,
                    payload=_payload(args),
                    harness=runtime_harness or default_harness,
                    guard_home=Path(guard_home) if guard_home else store.guard_home,
                    workspace=Path(workspace) if workspace else None,
                    deadline=deadline,
                )
            except Exception:
                unavailable = None
            if isinstance(unavailable, dict):
                return {"answer": unavailable}
            # The resident renderer is unavailable too. Keep the daemon's
            # existing fixed refusal as the last fail-closed response.
            return _review_fail_safe(args)
    return {"answer": answer if isinstance(answer, dict) else None}


def codex_live_decision(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    return _live_session(store, args, signed=False)


def codex_live_prepared(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    return _live_session(store, args, signed=True)


def _live_session(store: GuardStore, args: Mapping[str, Any], *, signed: bool) -> dict[str, object]:
    """Lend process-local handles to one native continuation. Never restart a lost exchange."""
    from ..codex_live_decision_revalidation import _unpack_native_input, codex_live_store_input
    from ..library_calls import LibraryCallError
    from ..native_hook_review_binding import AdmissionWriter, admission_channels
    from ..native_stdio import session
    from ..project_identity import _process_directory

    caller = LIBRARY_CALL_DEADLINE.get()
    started = time.monotonic()
    if caller is not None and started >= caller:
        return {"fresh_review": None}
    deadline = caller if caller is not None else started + 30
    validation = min(deadline, started + 1.45)
    server: Any = None
    reviewed: dict[str, object] | None = None
    now: str | None = None
    writer: AdmissionWriter | None = None

    def respond(step: dict[str, Any]) -> dict[str, object]:
        nonlocal server, reviewed, now, writer
        op = step["op"]
        if signed and op in ("bind", "effects") and time.monotonic() >= validation:
            raise LibraryCallError("invalid_arguments")
        if op == "bind":
            server = _server(store, step)
            return {"value": {"home_dir": str(server.home_dir), "cwd": _process_directory() if step["probe"] else None}}
        if op == "effects":
            _codex_live_store_effects(store, step["generation"], step["failure"], permissions_repaired=step["repaired"])
            return {"value": True}
        if op == "prepare" and not signed:
            now = datetime.now(timezone.utc).isoformat()
            original = codex_live_store_input(
                args["payload"], home_dir=server.home_dir, native_context=args.get("live_input_context")
            )
            prepared = store.prepare_codex_live_decision(request_id=step["request_id"], now=now, live_input=original)
            return {"value": {"original": original, "prepared": prepared}}
        if op == "fallback":
            return {"value": store.prepare_codex_live_fallback(step["request_id"], now=now or step["now"])}
        if op == "worker":
            try:
                reviewed, _ = _unpack_native_input({"precheck": {}, "hook_payload": step["wire"]})
                if reviewed is not None:
                    if step["settled"]:
                        return {"value": {"decoded": True}}
                    review = step["review"]
                    workspace = review["workspace"]
                    until = time.monotonic() + step["budget"] / 1000
                    answer = server.hook_worker.review_http_payload(
                        payload=dict(reviewed),
                        params={},
                        default_harness="codex",
                        home_dir=server.home_dir,
                        guard_home=store.guard_home,
                        workspace=Path(workspace) if workspace else None,
                        deadline=min(until, deadline),
                        event_name=step["event"],
                        worker_route=step["route"],
                        claim_saved_approval=False,
                        claimed_saved_allow_hash=review["claimed_saved_allow_hash"],
                        claimed_approval_request_id=review["claimed_approval_request_id"],
                        workspace_policy_observed=step["observed"],
                    )
                    return {"value": {"decoded": True, "response": answer}}
            except Exception:
                reviewed = None
            return {"value": {"decoded": False}}
        if op == "complete":
            return {
                "value": store.complete_codex_live_decision(
                    step["request_id"],
                    now=datetime.now(timezone.utc).isoformat(),
                    fresh_review=step["fresh_review"],
                    original_review_input=step["original_review_input"],
                )
            }
        if op == "witness" and reviewed is not None:
            if writer is None:
                writer = AdmissionWriter(
                    store,
                    "codex",
                    reviewed,
                    step["status"],
                    {"workspace": step["workspace"], "home_dir": str(server.home_dir)},
                )
            return {"value": {"unknown": writer.record(step["route"], None)}}
        raise LibraryCallError("invalid_arguments")

    request: dict[str, object] = {"signed": signed, "guard_home": str(store.guard_home)}
    if signed:
        request.update(message=args.get("message"), signature=args.get("signature"))
    else:
        request["args"] = {key: args.get(key) for key in ("request_id", "payload", "port", "daemon_pid", "home_dir")}
    request["admission"] = {**admission_channels(store), "record": True}
    result = session(
        "codex-live-session",
        deadline,
        request,
        respond,
        limit=8 * 1024 * 1024,
        probe=validation,
        feature="codex-live-session-witness-v2",
    )
    if not isinstance(result, dict):
        raise LibraryCallError("invalid_arguments")
    return result


HOOK_CALLS = {
    "hook.codex_live_decision": codex_live_decision,
    "hook.codex_live_prepared": codex_live_prepared,
    "hook.prepare": hook_prepare,
    "hook.ready": hook_ready,
    "hook.warm": hook_warm,
    "hook.review": hook_review,
}
