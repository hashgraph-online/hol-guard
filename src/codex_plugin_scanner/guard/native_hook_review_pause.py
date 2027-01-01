"""Transport for the resident's native review disposition plan."""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Callable, Mapping
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic as transport_clock
from typing import Any, NamedTuple

from .native_guard_store import GUARD_STORE_MAX_REQUEST_BYTES
from .native_hook_adapter import NativeHookAdapterError, _request_bytes
from .native_hook_review_binding import admitted_call_payload
from .native_stdio import NestedExchange
from .sqlite_tuning import sqlite_operation_deadline


class NativeHookReviewPauseError(RuntimeError):
    """The resident could not provide a bound disposition plan."""


class NativeHookReviewReuseCompletionError(RuntimeError):
    """The resident did not confirm the terminal review attempt."""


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


def require_review_time(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError("Native approval review deadline expired")


def select_review_pause(
    store: object,
    *,
    harness: str,
    review_evidence: Mapping[str, object] | None,
    workspace: Path | None,
    deadline: float | None,
    claim_saved_approval: bool,
    claimed_saved_allow_hash: str | None,
    claimed_approval_request_id: str | None,
    custom: bool,
    verdict: Mapping[str, object],
    payload: Mapping[str, object],
    relay_launch: Mapping[str, object] | None,
    nested: NestedExchange | None = None,
    package: Callable[[], bool] | None = None,
    delivery: Callable[[dict[str, Any]], dict[str, object]] | None = None,
    saved: bool = False,
) -> PauseSelection:
    clock = None
    if deadline is not None:
        wall = time.time() if claim_saved_approval else None
        clock = {"wall": wall, "remaining": deadline - time.monotonic()}
    inputs: dict[str, object] = {"evidence": review_evidence, "custom_response": custom}
    if delivery is None:
        inputs["saved_decision"] = saved
    result = _exchange_pause(
        store,
        selection={"harness": harness, "claim": claim_saved_approval, "clock": clock, "inputs": inputs},
        workspace=workspace,
        deadline=deadline,
        terminal=terminal_review_selection(verdict, payload, relay_launch, None),
        inspection_verdict=verdict,
        claimed_saved_allow_hash=claimed_saved_allow_hash,
        claimed_approval_request_id=claimed_approval_request_id,
        nested=nested,
        package=package,
        delivery=delivery,
    )
    if result.get("expired"):
        raise TimeoutError("Native approval review deadline expired")
    return PauseSelection(result["disposition"], result["reuse"], result["response"], result.get("operation"))


def _exchange_pause(
    store: object,
    *,
    selection: dict[str, object],
    workspace: Path | None,
    terminal: Mapping[str, object] | None = None,
    deadline: float | None = None,
    inspection_verdict: Mapping[str, object] | None = None,
    claimed_saved_allow_hash: str | None = None,
    claimed_approval_request_id: str | None = None,
    delivery: Callable[[dict[str, Any]], dict[str, object]] | None = None,
    package: Callable[[], bool] | None = None,
    nested: NestedExchange | None = None,
) -> dict[str, Any]:
    from .native_context import _native_runtime_status_memo
    from .native_hook_direct import _DRIVER
    from .native_stdio import driver_exchange

    effect = getattr(store, "native_review_pause_effect", None)
    status = _native_runtime_status_memo()
    caps = status.capabilities
    peer = None
    if status.available and status.compatible and caps is not None:
        peer = {
            "version": caps.runtime_version,
            "features": list(caps.features),
            "identified": status.identity is not None,
        }
    selection.update(
        peer=peer,
        claimed=claimed_saved_allow_hash is not None,
        deliver=delivery is not None,
        effect=callable(effect),
        has_verdict=inspection_verdict is not None,
    )
    frame: dict[str, object] = {"selection": selection}
    measured: dict[str, object] | None = None

    def store_args(step: dict[str, Any]) -> dict[str, Any]:
        return {
            **step["args"],
            "workspace": str(workspace) if workspace is not None else None,
            "now": datetime.now(tz=timezone.utc).isoformat(),
        }

    def request(step: dict[str, Any]) -> dict[str, Any]:
        args = store_args(step)
        attach = step.get("attach")
        if attach == "terminal":
            args["terminal_selection"] = {**(terminal or {}), **step["args"].get("terminal_selection", {})}
        elif attach == "inspection":
            args["inspection_verdict"] = dict(inspection_verdict or {})
        elif attach == "complete":
            args = {**(terminal or {}), **args}
        return {"action": "reuse", "method": step["method"], "args": args}

    def forward(step: dict[str, Any]) -> dict[str, object]:
        nonlocal measured
        op = step["op"]
        if op in ("command_block", "saved_decision", "enqueue", "selected", "record") and delivery is not None:
            return delivery(step)
        if op == "package" and package is not None:
            return {"ok": True, "answered": package()}
        if op == "verdict":
            return {"ok": True, "verdict": inspection_verdict}
        if op == "deadline":
            require_review_time(deadline)
            return {"ok": True}
        if op == "measure":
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
                settle = getattr(store, "submit_claimed_review", None)
                if not callable(settle):
                    return {"ok": False}
                value = settle(
                    step["method"],
                    **store_args(step),
                    claimed_saved_allow_hash=claimed_saved_allow_hash,
                    claimed_approval_request_id=claimed_approval_request_id,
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

    limit = max(transport_clock() + 1, deadline if deadline is not None else transport_clock() + 60)
    result = driver_exchange(_DRIVER, limit, frame, forward, status=status, nested=nested, propagate=True)
    if not isinstance(result, dict) or result.get("invalid"):
        raise NativeHookReviewPauseError("native_hook_review_pause_unavailable")
    if result.get("lost"):
        raise NativeHookReviewReuseCompletionError("native_hook_review_reuse_completion_unavailable")
    return result
