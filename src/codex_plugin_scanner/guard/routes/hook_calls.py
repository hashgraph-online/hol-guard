"""Library steps the native daemon's hook route calls in the resident library process.

The daemon owns ``POST /v1/hooks/<harness>`` and its readiness route: the
caller check, the deadline, directory trust, the admission scheduler and
every reply. What still lives in the Python library -- the hook worker, its
policy publisher and the audit log -- runs here, in the resident process so
the worker and its caches outlive one hook.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs

from ..library_call_deadline import LIBRARY_CALL_DEADLINE
from ..store import GuardStore

if TYPE_CHECKING:
    from ..hook_review.hook_worker import HookWorker

_SERVERS: dict[str, Any] = {}
_SERVERS_LOCK = threading.Lock()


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


def _legacy_runtime_harness(args: Mapping[str, Any]) -> str | None:
    query = args.get("query")
    values = parse_qs(query).get("runtime-harness") if isinstance(query, str) else None
    return (values[-1].strip() or None) if values else None


def _review_fail_safe(reason_code: str) -> dict[str, object]:
    return {
        "fail_safe": {
            "reason": "HOL Guard could not complete local hook review safely.",
            "reason_code": reason_code,
        }
    }


def hook_warm(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    """Builds the resident's hook worker before the first hook needs it."""

    server = _server(store, args)
    _ = server.hook_worker
    return {}


def hook_prepare(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    """Observe publication for the native daemon, or wait for an older caller."""

    server = _server(store, args)
    workspace_text = _text(args.get("workspace"))
    workspace = Path(workspace_text) if workspace_text else None
    worker = server.hook_worker
    deadline = _deadline(args)
    version = args.get("workspace_preparation_version")
    if type(version) is int and version == 2:
        from ..hook_review.hook_worker import WORKSPACE_POLICY_READINESS_TIMEOUT_SECONDS
        from ..hook_review.hook_worker_readiness import workspace_readiness_step

        step = args.get("workspace_convergence")
        if step == {"action": "refuse"}:
            return _hook_prepare_refusal(worker)
        deadline = min(deadline, time.monotonic() + WORKSPACE_POLICY_READINESS_TIMEOUT_SECONDS)
        caller_deadline = LIBRARY_CALL_DEADLINE.get()
        if caller_deadline is not None:
            deadline = min(deadline, caller_deadline)
        # Malformed current steps must remain distinct from an older worker's
        # empty success. A valid step may report observed ACKs within grace.
        proof_version = args.get("readiness_proof_version")
        supports_proof = type(proof_version) is int and proof_version == 1
        return workspace_readiness_step(
            worker,
            workspace,
            step,
            deadline=deadline,
            include_proof=supports_proof,
            allow_late_ready=True,
            registration_probe=args.get("workspace_registration_probe"),
            registration=args.get("workspace_registration"),
        ) or {"workspace_convergence": None}
    prepared = worker.prepare_workspace_policy(workspace, deadline=deadline)
    return _hook_prepare_refusal(worker) if prepared is None else {}


def _hook_prepare_refusal(worker: HookWorker) -> dict[str, object]:
    worker.metrics.record_route("native_fail_safe")
    publisher = getattr(worker, "policy_snapshot_publisher", None)
    last_error = getattr(publisher, "last_error", None)
    read_streak = getattr(publisher, "resident_failure_streak", None)
    streak = read_streak() if callable(read_streak) else 0
    return {
        "fail_safe": {
            "reason": "HOL Guard could not prepare the native policy safely. "
            "This is usually temporary. Retry this action.",
            "reason_code": "native_policy_not_ready",
            "policy_failure": {
                "last_error": last_error if isinstance(last_error, str) and len(last_error) <= 128 else None,
                "resident_failure_streak": min(max(0, streak), 1_000_000) if type(streak) is int else 0,
            },
        }
    }


def hook_ready(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    """Readiness: whether the workspace's policy is published within the readiness window."""

    from ..hook_review.hook_worker import WORKSPACE_POLICY_READINESS_TIMEOUT_SECONDS

    server = _server(store, args)
    workspace = _text(args.get("workspace"))
    if workspace is None:
        return {"prepared": False}
    proof_version = args.get("readiness_proof_version")
    supports_proof = type(proof_version) is int and proof_version == 1
    preparation_version = args.get("workspace_preparation_version")
    native_preparation = type(preparation_version) is int and preparation_version == 1
    deadline = time.monotonic() + WORKSPACE_POLICY_READINESS_TIMEOUT_SECONDS
    try:
        if type(preparation_version) is int and preparation_version == 2:
            from ..hook_review.hook_worker_readiness import workspace_readiness_step

            caller_deadline = LIBRARY_CALL_DEADLINE.get()
            if caller_deadline is not None:
                deadline = min(deadline, caller_deadline)
            return workspace_readiness_step(
                server.hook_worker,
                Path(workspace),
                args.get("workspace_convergence"),
                deadline=deadline,
                include_proof=supports_proof,
                registration_probe=args.get("workspace_registration_probe"),
                registration=args.get("workspace_registration"),
            )
        if native_preparation:
            return server.hook_worker.workspace_readiness_facts(
                Path(workspace), deadline=deadline, include_proof=supports_proof
            )
        prepared = server.hook_worker.prepare_workspace_policy(
            Path(workspace),
            deadline=deadline,
            **({"for_readiness": True} if supports_proof else {}),
        )
    except Exception:
        server.diagnostics.record_exception("native_workspace_readiness_failed")
        prepared = None
    if not isinstance(prepared, dict):
        return {"prepared": False}
    proof = prepared.get("direct_lane_proof") if supports_proof else None
    return {"prepared": True} if proof is None else {"prepared": True, "direct_lane_proof": proof}


def hook_review(store: GuardStore, args: Mapping[str, Any]) -> dict[str, object]:
    """The hook worker's answer, or the resident-rendered outage response."""

    from contextlib import nullcontext

    from ..hook_review.hook_worker_unavailable import unavailable_event_response
    from ..sqlite_tuning import sqlite_operation_deadline

    server = _server(store, args)
    deadline = _deadline(args)
    home_dir = _text(args.get("home_dir_effective"))
    guard_home = _text(args.get("guard_home_effective"))
    workspace = _text(args.get("workspace"))
    # A current daemon supplies null when it found no override. Only older
    # daemons omit the field and need the library to interpret the raw query.
    runtime_harness = args.get("runtime_harness")
    if "runtime_harness" not in args:
        runtime_harness = _legacy_runtime_harness(args)
    elif runtime_harness is not None and (
        not isinstance(runtime_harness, str) or not runtime_harness or runtime_harness != runtime_harness.strip()
    ):
        return _review_fail_safe("daemon_worker_exception")
    default_harness = _text(args.get("harness")) or ""
    with sqlite_operation_deadline(deadline) if deadline is not None else nullcontext():
        try:
            answer = server.hook_worker.review_http_payload(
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
            return _review_fail_safe("daemon_worker_exception")
    return {"answer": answer if isinstance(answer, dict) else None}


_LIVE_DECISION_REVIEW_SECONDS = 1.45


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

    import hmac
    import json

    from ..library_calls import LibraryCallError
    from ..native_daemon_manage import load_guard_daemon_auth_token

    message = args.get("message")
    signature = args.get("signature")
    token = load_guard_daemon_auth_token(store.guard_home)
    if not token or not isinstance(message, str) or not isinstance(signature, str) or not signature.isascii():
        raise LibraryCallError("invalid_arguments")
    expected = hmac.digest(token.encode(), b"hol-guard:codex-live-prepared:v1\0" + message.encode(), "sha256")
    if not hmac.compare_digest(expected.hex(), signature):
        raise LibraryCallError("invalid_arguments")
    decoded = json.loads(message)
    if not isinstance(decoded, dict):
        raise LibraryCallError("invalid_arguments")
    if decoded.get("store_effects") is True:
        _codex_live_store_effects(store, decoded.get("outbox_generation"), decoded.get("failure"))
        return {"notified": True}
    if decoded.get("probe") is True:
        from ..project_identity import _process_directory

        home_dir = _server(store, decoded).home_dir
        if not isinstance(home_dir, Path) or decoded.get("home_dir") != str(home_dir):
            raise LibraryCallError("invalid_arguments")
        return {"prepared_protocol": 1, "cwd": _process_directory(), "projected_hook_payload": True}
    return _codex_live_decision(store, decoded, prepared_by_edge=True)


def _codex_live_store_effects(
    store: GuardStore, generation: object, failure: object, *, permissions_repaired: bool = False
) -> None:
    import sqlite3

    from ..library_calls import LibraryCallError
    from ..native_guard_store import _raise_for_code
    from ..store_review_event_outbox_schema import notify_review_event_wake

    if generation is not None and (type(generation) is not int or generation < 0):
        raise LibraryCallError("invalid_arguments")
    if not permissions_repaired:
        store._repair_store_permissions()
    if failure is not None:
        if failure not in ("native_guard_store_sqlite_corrupt", "native_guard_store_sqlite_io"):
            raise LibraryCallError("invalid_arguments")
        try:
            _raise_for_code(failure, None)
        except sqlite3.DatabaseError as error:
            store._recover_fatal_sqlite_store(error)
            raise
    notify_review_event_wake(store.path, generation)


def _codex_live_decision(store: GuardStore, args: Mapping[str, Any], *, prepared_by_edge: bool) -> dict[str, object]:
    from ..codex_live_decision import complete_codex_live_decision, resolve_codex_live_allow_authority
    from ..codex_live_decision_revalidation import codex_live_store_input, review_codex_live_allow
    from ..library_calls import LibraryCallError

    request_id = args.get("request_id")
    payload = args.get("payload")
    if not isinstance(request_id, str) or not request_id or not isinstance(payload, dict):
        raise LibraryCallError("invalid_arguments")
    server = _server(store, args)
    home_dir: Path = server.home_dir
    supplied_budget = payload.get("review_budget_ms")
    review_budget_ms = supplied_budget if type(supplied_budget) is int and supplied_budget > 0 else None
    projected_hook_payload = (
        prepared_by_edge
        and args.get("review_only") is True
        and isinstance(args.get("projected_review"), dict)
        and isinstance(payload.get("projected_hook_payload"), list)
        and isinstance(payload.get("event_name"), str)
        and isinstance(payload.get("worker_route"), str)
        and review_budget_ms is not None
    )
    review_budget = (
        review_budget_ms / 1000
        if projected_hook_payload and review_budget_ms is not None
        else _LIVE_DECISION_REVIEW_SECONDS
    )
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
    if prepared is None:
        request = store.get_approval_request(request_id)
        previous = store.get_request_resume(request_id)
        authority_resolved = (
            isinstance(request, Mapping)
            and request.get("resolution_action") == "allow"
            and resolve_codex_live_allow_authority(store, request=request, request_id=request_id, now=now) is not None
        )
    else:
        request = prepared.get("request")
        previous = prepared.get("previous")
        authority_resolved = prepared["authority_resolved"] is True
    reviewed_payload: dict[str, object] | None = None
    reviewed_workspace: Path | None = None

    def review(
        hook_payload: dict[str, object],
        workspace: Path | None,
        claimed_hash: str | None,
        claimed_request_id: str | None,
    ) -> Mapping[str, object] | None:
        nonlocal reviewed_payload, reviewed_workspace
        result = server.hook_worker.review_http_payload(
            payload=dict(hook_payload),
            params={},
            default_harness="codex",
            home_dir=home_dir,
            guard_home=store.guard_home,
            workspace=workspace,
            deadline=time.monotonic() + review_budget,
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
        from ..codex_live_decision_revalidation import _hook_payload, _unpack_native_input

        reviewed_response = None
        projected = args["projected_review"]
        if isinstance(projected, dict):
            try:
                if projected_hook_payload:
                    hook_payload, _ = _unpack_native_input(
                        {"precheck": {}, "hook_payload": payload["projected_hook_payload"]}
                    )
                else:
                    hook_payload = _hook_payload(payload)
                if hook_payload is not None:
                    workspace = projected["workspace"]
                    workspace_path = Path(workspace) if workspace else None
                    if "fresh_review" in args:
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
        reviewed_response = review_codex_live_allow(
            request,
            payload,
            home_dir=home_dir,
            guard_home=store.guard_home,
            reviewer=review,
            previous=previous,
            request_id=request_id,
            authority_resolved=authority_resolved,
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
        result = complete_codex_live_decision(
            store,
            request_id=request_id,
            now=datetime.now(timezone.utc).isoformat(),
            fresh_review=reviewed_response,
            original_review_input=original_review_input,
        )
    admission_handled = result.pop("review_admission_handled", False)
    if (
        admission_handled is not True
        and result.get("completed") is True
        and result.get("action") == "allow"
        and reviewed_payload is not None
        and reviewed_response is not None
    ):
        from ..native_hook_review_binding import admit_accepted_call

        admit_accepted_call(
            store,
            harness="codex",
            payload=reviewed_payload,
            response=reviewed_response,
            relay_launch=relay_launch,
        )
    return {"status": 200 if result.get("completed") is True else 409, "body": dict(result), "no_store": False}


HOOK_CALLS = {
    "hook.codex_live_decision": codex_live_decision,
    "hook.codex_live_prepared": codex_live_prepared,
    "hook.prepare": hook_prepare,
    "hook.ready": hook_ready,
    "hook.warm": hook_warm,
    "hook.review": hook_review,
}
