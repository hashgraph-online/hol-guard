"""Transport for the resident's native review disposition plan."""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Callable, Mapping
from contextlib import nullcontext
from pathlib import Path
from typing import Any, NamedTuple

from .native_guard_store import GUARD_STORE_MAX_REQUEST_BYTES
from .native_hook_adapter import NativeHookAdapterError, _request_bytes
from .native_hook_review_binding import _review_settle_identity, admitted_call_payload
from .native_stdio import NestedExchange
from .sqlite_tuning import sqlite_operation_deadline


def _reply_contract() -> dict[str, Any]:
    from .hook_review.hook_fail_closed import PAUSE_DELIVERY

    return PAUSE_DELIVERY["replies"]


class NativeHookReviewPauseError(RuntimeError):
    """The resident could not provide a bound disposition plan."""


class NativeHookReviewReuseCompletionError(RuntimeError):
    """The resident did not confirm the terminal review attempt."""


class PausePlan(NamedTuple):
    action: str
    without_reuse: str | None = None


class PausePreview(NamedTuple):
    reuse: str | None
    plan: PausePlan | None
    terminal_reuse: bool = False
    selected_without_spend: bool = False


class PauseSelection(NamedTuple):
    disposition: str
    reuse: str | None = None
    response: dict[str, object] | None = None
    operation: str | None = None


def terminal_review_selection(
    verdict: Mapping[str, object],
    payload: Mapping[str, object],
    relay_launch: Mapping[str, object] | None,
    spend_before_ms: int | None,
) -> dict[str, object]:
    review: dict[str, object] = {
        "terminal_review": {
            "verdict": dict(verdict),
            "payload": dict(payload) if relay_launch is not None else admitted_call_payload(payload),
            "relay_launch": dict(relay_launch) if relay_launch is not None else None,
        }
    }
    if spend_before_ms is not None:
        review["spend_before_ms"] = spend_before_ms
    return review


def _exchange_pause(
    store: object,
    *,
    harness: str,
    artifact_id: str,
    tool_name: str,
    launch_target: str,
    workspace: Path | None,
    identity: str | None,
    inputs: Mapping[str, object],
    terminal: Mapping[str, object] | None = None,
    deadline: float | None = None,
    inspection_verdict: Mapping[str, object] | None = None,
    claim_saved_approval: bool = False,
    claimed_saved_allow_hash: str | None = None,
    claimed_approval_request_id: str | None = None,
    spend_before_ms: int | None = None,
    only: str | None = None,
    finish: bool = False,
    delivery: Callable[[dict[str, Any]], dict[str, object]] | None = None,
    package: Callable[[], bool] | None = None,
    expired: bool = False,
    nested: NestedExchange | None = None,
    preview: Callable[..., dict[str, object] | PauseSelection | None] | None = None,
    check_deadline: Callable[[], None] | None = None,
    scalar: Callable[..., str | None] | None = None,
    peek: bool = False,
    confirm: bool = False,
) -> dict[str, Any]:
    from .native_context import _native_runtime_status_memo
    from .native_hook_direct import _DRIVER
    from .native_stdio import driver_exchange

    effect = getattr(store, "native_review_pause_effect", None)
    status = _native_runtime_status_memo()
    feature = "hook-review-inspection-response-v1"
    caps = status.capabilities
    inspect = (
        inspection_verdict is not None and status.available and status.compatible and caps and feature in caps.features
    )
    frame: dict[str, object] = {
        "selection": {
            "claim": claim_saved_approval,
            "claimed": claimed_saved_allow_hash is not None,
            "expired": expired,
            "harness": harness,
            "inputs": inputs,
            "only": only,
            "finish": finish,
            "deliver": delivery is not None,
            "bound": identity is not None and bool(launch_target),
            "effect": callable(effect) and identity is not None and bool(launch_target),
            "peek": peek,
            "confirm": confirm,
            "spend_before_ms": spend_before_ms,
            "inspection": feature if inspect else None,
        }
    }
    measured: dict[str, object] | None = None

    def request(step: dict[str, Any]) -> dict[str, Any]:
        args = _review_settle_identity(harness, artifact_id, tool_name, launch_target, workspace)
        args.update(step["args"], artifact_hash=identity)
        attach = step.get("attach")
        if attach == "terminal":
            selection = dict(terminal or {})
            if inputs.get("containment_receipt_only") is True:
                selection["render_containment"] = True
            args.update(terminal_selection=selection, render_expired_retry=True)
        elif attach == "inspection":
            args["inspection_verdict"] = dict(inspection_verdict or {})
        elif attach == "complete":
            args.update(terminal or {})
        return {"action": "reuse", "method": step["method"], "args": args}

    def forward(step: dict[str, Any]) -> dict[str, object]:
        nonlocal measured
        op = step["op"]
        if op in ("enqueue", "selected", "record") and finish and delivery is not None:
            return delivery(step)
        if op == "package" and finish and package is not None:
            return {"ok": True, "answered": package()}
        if op == "verdict" and finish:
            return {"ok": True, "verdict": inspection_verdict}
        if op == "deadline" and check_deadline:
            check_deadline()
            return {"ok": True}
        if step.get("attach") == "scalar" and scalar is not None:
            args = step["args"]
            outcome = scalar(
                store,
                harness=harness,
                artifact_id=artifact_id,
                tool_name=tool_name,
                launch_target=launch_target,
                workspace=workspace,
                identity=identity,
                spend=args["spend"],
                require_confirmation=args["spend"],
                peek=args.get("peek", False),
                spend_before_ms=args.get("spend_before_ms"),
            )
            return {"ok": True, "value": outcome}
        if op == "measure":
            if step["step"]["attach"] == "complete" and check_deadline:
                check_deadline()
            measured = request(step["step"])
            try:
                fits = _request_bytes(measured) <= GUARD_STORE_MAX_REQUEST_BYTES
            except NativeHookAdapterError:
                fits = False
            if not fits:
                measured = None
            return {"ok": True, "fits": fits}
        try:
            if op == "claimed":
                settle = getattr(store, "settle_claimed_native_review", None)
                if not callable(settle) or identity is None:
                    return {"ok": False}
                value = settle(
                    **_review_settle_identity(harness, artifact_id, tool_name, launch_target, workspace),
                    identity=identity,
                    claimed_saved_allow_hash=claimed_saved_allow_hash,
                    claimed_approval_request_id=claimed_approval_request_id,
                    claim_saved_approval=claim_saved_approval,
                    spend_before_ms=spend_before_ms if claim_saved_approval else None,
                    pause_plan=inputs,
                )
            elif op == "legacy":
                legacy = getattr(store, "settle_native_review_reuse", None)
                if not callable(legacy):
                    return {"ok": True, "failed": True}
                value = legacy(**request(step)["args"])
            elif op == "effect" and callable(effect):
                outgoing = measured or request(step)
                measured = None
                with sqlite_operation_deadline(deadline) if deadline is not None and step["bounded"] else nullcontext():
                    if preview is not None and step["attach"] not in {"complete", "scalar"}:
                        observed = preview(effect, **outgoing)
                        if observed is None:
                            return {"ok": True, "missing": True}
                        if isinstance(observed, PauseSelection):
                            value = {
                                "action": observed.disposition,
                                "reuse": observed.reuse,
                                "response": observed.response,
                            }
                        else:
                            return observed
                    else:
                        value = effect(**outgoing)
            else:
                return {"ok": False}
            return {"ok": True, "value": dict(value) if isinstance(value, Mapping) else value}
        except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error) as error:
            return {
                "ok": True,
                "failed": True,
                "unknown": getattr(error, "reason", None) == "native_guard_store_method_unknown",
            }

    limit = max(time.monotonic() + 1, deadline if deadline is not None else time.monotonic() + 60)
    result = driver_exchange(_DRIVER, limit, frame, forward, status=status, nested=nested, propagate=True)
    if not isinstance(result, dict) or result.get("invalid"):
        raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
    if result.get("lost"):
        raise NativeHookReviewReuseCompletionError("native_hook_review_reuse_completion_unavailable")
    return result


def native_hook_review_pause_preview(
    store: object, *, select_without_spend: bool = False, select_expired_retry: bool = False, **facts: Any
) -> PausePreview | PauseSelection | None:
    if select_without_spend:
        mode = "inspect"
    elif select_expired_retry:
        mode = "expired"
    elif facts.get("terminal") is not None:
        mode = "terminal"
    else:
        mode = "preview"
    reply = _exchange_pause(store, only=mode, **facts)
    if reply.get("missing"):
        return None
    if reply.get("selected"):
        return PauseSelection(reply["action"], reply["reuse"], reply["response"])
    plan = PausePlan(reply["action"], reply.get("fallback")) if "action" in reply else None
    return PausePreview(reply.get("reuse"), plan, reply.get("terminal", False), reply.get("inspected", False))


def native_hook_review_claimed_selection(store: object, **facts: Any) -> PauseSelection:
    reply = _exchange_pause(store, only="claimed", **facts)
    return PauseSelection(reply["action"], reply["reuse"])


def pause_actions(inputs: Mapping[str, object]) -> tuple[str, str]:
    from .hook_review.hook_fail_closed import PAUSE_DELIVERY

    flags = [inputs.get(field) for field in PAUSE_DELIVERY["fields"]]
    if all(isinstance(value, bool) for value in flags):
        for row, (absent, present) in PAUSE_DELIVERY["rows"]:
            if row == flags:
                return absent, present
    raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")


def dispatch_claimed_review(
    send: Callable[[str, Mapping[str, object]], object],
    args: dict[str, object],
    inputs: Mapping[str, object],
) -> object:
    """Negotiate before the only store call, including for audited reads."""
    from .native_context import _native_runtime_status_memo
    from .native_hook_availability import projected_route

    wire = _reply_contract()["lookup"]
    facts = {"claim_saved_approval": args["claim_saved_approval"]}
    if facts["claim_saved_approval"] is False and "spend_before_ms" not in args:
        status = _native_runtime_status_memo()
        caps = status.capabilities
        if status.available and status.compatible and status.identity is not None and caps is not None:
            facts["version"] = caps.runtime_version
            facts.update({name: name in caps.features for name in wire["features"]})
    route = projected_route(wire["route"], facts, {"$deadline": "spend_before_ms" in args})
    if route == "plan":
        return send(wire[route], args)
    if route == "scalar":
        absent, _ = pause_actions(inputs)
        del args["pause_plan"]
        outcome = send(wire[route], args)
        for reply in wire["responses"][absent]:
            if reply["reuse"] == outcome:
                return dict(reply)
    raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
