"""Resident projection of the committed hook review binding."""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import TypeVar

from .native_execution import _resident_request
from .native_hook_availability import offline_availability
from .native_payload_facts import project_fact_inputs
from .native_runtime import native_runtime_status
from .native_runtime_resilience import native_record_resident_failure, native_record_resident_success

_TRANSPORT = offline_availability()["resident_transport"]
_BINDING = _TRANSPORT["binding"]


def native_hook_review_binding(
    marker: Mapping[str, object],
    business_identity: bytes,
    cli_revision: object,
    guard_home: Path,
    *,
    deadline: float | None = None,
) -> str | None:
    """Validate and project one committed binding through the resident."""

    if cli_revision is not None and type(cli_revision) is not int:
        return None
    status = native_runtime_status(deadline_monotonic=deadline)
    if status.identity is None:
        return None
    timeout_seconds = _BINDING["timeout_ms"] / 1000
    if deadline is not None:
        timeout_seconds = min(timeout_seconds, deadline - time.monotonic())
    if timeout_seconds <= 0:
        return None
    snapshot = dict(marker)
    request: dict[str, object] = {
        "schema": _BINDING["schema"],
        "request_id": f"hook-review-binding-{uuid.uuid4().hex}",
        "marker": snapshot,
        "business_identity_hex": business_identity.hex(),
        "cli_revision": cli_revision,
    }
    try:
        expected = [snapshot.get(key) for key in _BINDING["marker"]]
        expected.extend(request[key] for key in _BINDING["suffix"])
        # Freeze the request before transport. Comparing JSON keeps boolean
        # stamps distinct from integers both here and across the review.
        binding = json.dumps(expected, sort_keys=True, allow_nan=False)
        response = _resident_request(
            operation="hook_review_binding",
            request=request,
            guard_home=guard_home,
            timeout_seconds=timeout_seconds,
            required_feature=_BINDING["feature"],
            response_schema=_TRANSPORT["schemas"]["hook_review_binding"],
            record_success=False,
            status=status,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        return None
    if response is None:
        return None
    result = response.get("result") if isinstance(response, Mapping) else None
    token = result.get("token") if isinstance(result, Mapping) else None
    try:
        matches = isinstance(token, list) and json.dumps(token, sort_keys=True, allow_nan=False) == binding
    except (ValueError, TypeError, RecursionError):
        matches = False
    if (
        not isinstance(result, Mapping)
        or set(result) != {"request_id", "token"}
        or result.get("request_id") != request["request_id"]
        or not matches
    ):
        native_record_resident_failure(status.identity.sha256, guard_home, reason="native_hook_review_binding_result")
        return None
    native_record_resident_success(status.identity.sha256, guard_home)
    return binding


__all__ = ["native_hook_review_binding"]


def _review_settle_identity(
    harness: str, artifact_id: str, tool_name: str, launch_target: str, workspace: Path | None
) -> dict[str, object]:
    return {
        "harness": harness,
        "artifact_id": artifact_id,
        "artifact_name": tool_name,
        "launch_target": launch_target,
        "workspace": str(workspace) if workspace is not None else None,
        "now": datetime.now(tz=timezone.utc).isoformat(),
    }


def native_review_settle(
    store: object,
    *,
    harness: str,
    artifact_id: str,
    tool_name: str,
    launch_target: str,
    workspace: Path | None,
    identity: str | None,
    spend: bool,
    require_confirmation: bool = False,
    peek: bool = False,
    spend_before_ms: int | None = None,
) -> str | None:
    from .native_hook_review_pause import _exchange_pause

    result = _exchange_pause(
        store,
        harness=harness,
        artifact_id=artifact_id,
        tool_name=tool_name,
        launch_target=launch_target,
        workspace=workspace,
        identity=identity,
        inputs={},
        only="scalar",
        claim_saved_approval=spend,
        peek=peek,
        confirm=require_confirmation,
        spend_before_ms=spend_before_ms,
    )
    return result["reuse"]


def native_review_settle_claimed_payload(
    store: object,
    *,
    harness: str,
    payload: Mapping[str, object],
    workspace: Path | None,
    identity: str,
    claimed_saved_allow_hash: str,
    claimed_approval_request_id: str | None,
    spend: bool,
    spend_before_ms: int | None = None,
    final_response: Mapping[str, object] | None = None,
) -> str | dict[str, object] | None:
    """Transport a claimed retry to Rust, which derives its identity facts."""

    from .hook_review.hook_fail_closed import PAUSE_DELIVERY

    settle = getattr(store, "settle_claimed_native_review_payload", None)
    if not callable(settle):
        return None
    args: dict[str, object] = {
        "harness": harness,
        # Keep the Rust-owned identity facts within the resident transport bound.
        "payload": project_fact_inputs(payload, harness=harness),
        "workspace": str(workspace) if workspace is not None else None,
        "identity": identity,
        "claimed_saved_allow_hash": claimed_saved_allow_hash,
        "claimed_approval_request_id": claimed_approval_request_id,
        "claim_saved_approval": spend,
        "now": datetime.now(tz=timezone.utc).isoformat(),
    }
    if spend_before_ms is not None:
        args["spend_before_ms"] = spend_before_ms
    if final_response is not None:
        args["final_review"] = {"approval_reuse_status": final_response.get("approval_reuse_status")}
    try:
        settled = settle(**args)
    except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error):
        return None
    if final_response is not None and settled == "unchanged":
        return "unchanged"
    if final_response is not None and isinstance(settled, dict):
        from .hook_review.hook_fail_closed import kept_for_retry

        return settled if settled == kept_for_retry(harness) else None
    return settled if (isinstance(settled, str) and settled in PAUSE_DELIVERY["replies"]["terminal"]["reuse"]) else None


def relay_launch(
    workspace: Path | None, home_dir: Path | None, *, claim: bool, claimed: bool = False
) -> dict[str, object] | None:
    from .hook_review.hook_fail_closed import PAUSE_DELIVERY
    from .native_hook_availability import projected_route

    facts = {"home": home_dir is not None, "claim": claim, "claimed": claimed}
    if projected_route(PAUSE_DELIVERY["admission"]["relay"], facts, {}) != "launch":
        return None
    return {"workspace": workspace and str(workspace), "home_dir": str(home_dir)}


def admitted_call_payload(payload: Mapping[str, object]) -> dict[str, object]:
    from .hook_review.hook_fail_closed import PAUSE_DELIVERY

    return {key: payload[key] for key in PAUSE_DELIVERY["admission"]["witness"] if key in payload}


_Response = TypeVar("_Response", dict[str, object], None)


def admit_accepted_call(
    store: object,
    *,
    harness: str,
    payload: Mapping[str, object],
    response: _Response,
    relay_launch: Mapping[str, object] | None = None,
    pause_action: str | None = None,
    claim_saved_approval: bool = True,
    claimed: bool = False,
    live_result: Mapping[str, object] | None = None,
) -> _Response:
    """Give the resident the final review evidence before the hook returns.

    ``relay_launch`` (the launch's ``workspace`` and ``home_dir``) also hands the reviewed payload to
    the resident, which records an approved browser call for Guard's relay when the launch is
    relayed. The resident owns that decision.
    """

    if response is None or "approval_reuse_status" not in response:
        return response
    from .hook_review.hook_fail_closed import PAUSE_DELIVERY
    from .native_hook_availability import projected_route

    plan = PAUSE_DELIVERY["admission"]
    status = response["approval_reuse_status"]
    stamps: dict[str, object] = {
        "harness": harness,
        "status": status,
        "claim": claim_saved_approval,
        "claimed": claimed,
    }
    if live_result is not None:
        tree = plan["live"]
        stamps.update(
            completed=live_result.get("completed"),
            action=live_result.get("action"),
            handled=live_result.get("review_admission_handled", False),
        )
    elif pause_action is not None:
        if not isinstance(claim_saved_approval, bool) or not isinstance(claimed, bool):
            return response
        tree = plan["pause"].get(pause_action)
    else:
        tree = plan["worker"]
    family = projected_route(tree, stamps, {})
    if family not in plan["routes"] or not isinstance(harness, str):
        return response
    direct = getattr(store, "record_native_review_admission", None)
    bridge = getattr(store, "native_review_pause_effect", None)
    legacy = getattr(store, "record_native_admitted_call", None)
    mask = 4 * callable(bridge) + 2 * callable(direct) + callable(legacy)
    routes = plan["routes"][family][mask]
    if not routes:
        return response
    witness = {
        "harness": harness,
        "payload": admitted_call_payload(payload),
        "now": datetime.now(tz=timezone.utc).isoformat(),
    }
    record_args = {**witness, "approval_reuse_status": status}
    if relay_launch is not None:
        record_args["relay_call"] = {**relay_launch, "payload": dict(payload)}
    for route in routes:
        try:
            if route == "pause" and callable(bridge):
                bridge(action=pause_action, method="record_native_review_admission", args=record_args)
            elif route == "direct" and callable(direct):
                direct(**record_args)
            elif route == "legacy" and callable(legacy):
                legacy(**witness)
            break
        except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error) as error:
            # Only a definitive unsupported operation can advance the plan.
            if getattr(error, "reason", None) != "native_guard_store_method_unknown":
                break
    return response


__all__ += [
    "admit_accepted_call",
    "native_review_settle",
    "native_review_settle_claimed_payload",
]
