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
from .codex_live_prepared import decode_prepared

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
    """``POST /v1/requests/<id>/live-decision``: the waiting Codex hook's decision.

    The Codex hook bridge holds the original hook open while the request is
    reviewed, then posts the exact hook input here. An allow is honoured only
    when the request still holds its one-shot authority and a fresh review of
    that input, through the resident's hook worker, authorizes it; the store
    then records the terminal decision the bridge answers the harness with.
    """

    return _codex_live_decision(store, args, prepared_by_edge=False)


def codex_live_prepared(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    """Continue a decision whose authority preparation ran in the Rust edge."""

    from ..library_calls import LibraryCallError

    decoded = decode_prepared(store, args)
    if decoded.get("store_effects") is True:
        _codex_live_store_effects(store, decoded.get("outbox_generation"), decoded.get("failure"))
        return {"notified": True}
    if decoded.get("probe") is True:
        from ..project_identity import _process_directory

        home_dir = _server(store, decoded).home_dir
        if not isinstance(home_dir, Path) or decoded.get("home_dir") != str(home_dir):
            raise LibraryCallError("invalid_arguments")
        probe = offline_availability()["workspace_steps"]["protocol"]["live"]["probe"]
        return {**probe, "cwd": _process_directory()}
    return _codex_live_decision(store, decoded, prepared_by_edge=True)


def _codex_live_decision(store: GuardStore, args: Mapping[str, Any], *, prepared_by_edge: bool) -> dict[str, object]:
    from ..codex_live_decision_revalidation import codex_live_store_input, review_codex_live_allow
    from ..hook_review.hook_fail_closed import WORKSPACE_STEPS
    from ..library_calls import LibraryCallError

    request_id = args.get("request_id")
    payload = args.get("payload")
    if not isinstance(request_id, str) or not request_id or not isinstance(payload, dict):
        raise LibraryCallError("invalid_arguments")
    server = _server(store, args)
    home_dir: Path = server.home_dir

    live = WORKSPACE_STEPS["protocol"]["live"]
    budget_ms: int = live["budget_ms"]
    projected_hook_payload = prepared_by_edge and "projected_hook_payload" in payload
    if projected_hook_payload:
        supplied = payload.get("review_budget_ms")
        facts = {
            "$edge": prepared_by_edge,
            "$review": args.get("review_only") is True and isinstance(args.get("projected_review"), dict),
            "$payload": isinstance(payload.get("projected_hook_payload"), list),
        }
        if (
            projected_route(live["projection"], payload, facts) != "review"
            or type(supplied) is not int
            or not 0 < supplied <= budget_ms
        ):
            raise LibraryCallError("invalid_arguments")
        budget_ms = supplied
    review_budget = budget_ms / 1000
    if prepared_by_edge:
        if not isinstance(home_dir, Path) or args.get("home_dir") != str(home_dir):
            raise LibraryCallError("invalid_arguments")
        now = args.get("now")
        original = args.get("original")
        prepared = args.get("prepared")
        if (
            not isinstance(now, str)
            or not isinstance(original, dict)
            or (not projected_hook_payload and not isinstance(payload.get("hook_input"), str))
            or original.get("home_dir") != args.get("home_dir")
            or "prepared" not in args
            or (
                prepared is not None
                and (not isinstance(prepared, dict) or not isinstance(prepared.get("authority_resolved"), bool))
            )
        ):
            raise LibraryCallError("invalid_arguments")
        if not projected_hook_payload:
            original = {**original, "hook_input": payload["hook_input"]}
        _codex_live_store_effects(
            store,
            args.get("outbox_generation"),
            args.get("failure"),
            permissions_repaired=projected_hook_payload and payload.get("store_permissions_repaired") is True,
        )
    else:
        now = datetime.now(timezone.utc).isoformat()
        original = codex_live_store_input(payload, home_dir=home_dir, native_context=args.get("live_input_context"))
        prepared = store.prepare_codex_live_decision(request_id=request_id, now=now, live_input=original)
    reviewed_payload: dict[str, object] | None = None
    reviewed_workspace: Path | None = None

    def review(
        hook_payload: dict[str, object],
        workspace: Path | None,
        claimed_hash: str | None,
        claimed_request_id: str | None,
    ) -> Mapping[str, object] | None:
        nonlocal reviewed_payload, reviewed_workspace
        now_monotonic = time.monotonic()
        review_deadline = now_monotonic + review_budget
        if projected_hook_payload:
            # The daemon's resident-call budget already covers queueing. Keep
            # the payload budget as a cap for older daemons and direct calls.
            caller_deadline = LIBRARY_CALL_DEADLINE.get()
            if caller_deadline is not None:
                if caller_deadline <= now_monotonic:
                    return None
                review_deadline = min(review_deadline, caller_deadline)
        result = server.hook_worker.review_http_payload(
            payload=dict(hook_payload),
            params={},
            default_harness="codex",
            home_dir=home_dir,
            guard_home=store.guard_home,
            workspace=workspace,
            deadline=review_deadline,
            event_name=payload["event_name"] if projected_hook_payload else None,
            worker_route=payload["worker_route"] if projected_hook_payload else None,
            claim_saved_approval=False,
            claimed_saved_allow_hash=claimed_hash,
            claimed_approval_request_id=claimed_request_id,
            workspace_policy_observed=projected_hook_payload and payload.get("workspace_policy_observed") is True,
        )
        reviewed_payload = dict(hook_payload)
        reviewed_workspace = workspace
        return result

    if prepared_by_edge and "projected_review" in args:
        from ..codex_live_decision_revalidation import _project_input, _unpack_native_input

        reviewed_response = None
        projected = args["projected_review"]
        if isinstance(projected, dict):
            try:
                if projected_hook_payload:
                    hook_payload, _ = _unpack_native_input(
                        {"precheck": {}, "hook_payload": payload["projected_hook_payload"]}
                    )
                else:
                    hook_payload, _ = _project_input(payload["hook_input"], guard_home=store.guard_home)
                if hook_payload is not None:
                    workspace = projected["workspace"]
                    workspace_path = Path(workspace) if workspace else None
                    if args["worker_step"] == "settle":
                        # The Rust edge already ran the worker for this signed input.
                        reviewed_payload = hook_payload
                        reviewed_workspace = workspace_path
                        answer = args["fresh_review"]
                    else:
                        answer = review(
                            hook_payload,
                            workspace_path,
                            projected["claimed_saved_allow_hash"],
                            projected["claimed_approval_request_id"],
                        )
                    if isinstance(answer, Mapping):
                        reviewed_response = dict(answer)
            except Exception:
                # Failure to decode or review must never release the waiting hook.
                reviewed_response = None
    else:
        if prepared is None:
            prepared = store.prepare_codex_live_fallback(request_id, now=now)
        reviewed_response = review_codex_live_allow(
            prepared.get("request"),
            payload,
            home_dir=home_dir,
            guard_home=store.guard_home,
            reviewer=review,
            previous=prepared.get("previous"),
            request_id=request_id,
            authority_resolved=prepared["authority_resolved"] is True,
            prepared=prepared,
        )
    if prepared_by_edge and args.get("review_only") is True:
        return {"fresh_review": reviewed_response}
    relay_launch = {
        "workspace": None if reviewed_workspace is None else str(reviewed_workspace),
        "home_dir": None if server.home_dir is None else str(server.home_dir),
    }
    original_review_input = (
        {"original": original, "workspace": relay_launch["workspace"]}
        if original is not None and reviewed_payload is not None and reviewed_response is not None
        else None
    )
    if prepared_by_edge and isinstance(args.get("settled"), dict):
        result = dict(args["settled"])
    else:
        result = store.complete_codex_live_decision(
            request_id,
            now=datetime.now(timezone.utc).isoformat(),
            fresh_review=reviewed_response,
            original_review_input=original_review_input,
        )
    if reviewed_payload is not None and reviewed_response is not None:
        from ..native_hook_review_binding import admit_accepted_call

        admit_accepted_call(
            store,
            harness="codex",
            payload=reviewed_payload,
            response=reviewed_response,
            relay_launch=relay_launch,
            live_result=result,
        )
    result.pop("review_admission_handled", None)
    return {**live["reply"][int(result.get("completed") is True)], "body": dict(result)}


HOOK_CALLS = {
    "hook.codex_live_decision": codex_live_decision,
    "hook.codex_live_prepared": codex_live_prepared,
    "hook.prepare": hook_prepare,
    "hook.ready": hook_ready,
    "hook.warm": hook_warm,
    "hook.review": hook_review,
}
