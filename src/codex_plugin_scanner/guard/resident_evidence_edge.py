"""Rust-first routing for one native hook edge's outstanding evidence."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .native_runtime_values import NativeRuntimeStatus
    from .resident_evidence_client import ResidentEvidenceClient


def activity_response(response: Mapping[str, object]) -> dict[str, object]:
    from .hook_review.hook_fail_closed import EVIDENCE_DELIVERY

    return {key: response[key] for key in EVIDENCE_DELIVERY["writer"]["response"] if key in response}


def post_tool_edge_request_too_large(
    operation: str, request: Mapping[str, object], timeout_seconds: float, max_request_bytes: int
) -> bool:
    """Check the complete envelope before the resident can receive it."""
    envelope = {
        "operation": operation,
        "request": dict(request),
        "deadline_budget_ms": max(1, int(timeout_seconds * 1_000)),
    }
    return len(json.dumps(envelope).encode("utf-8")) > max_request_bytes


def writer_steps(phase: str, facts: tuple[bool, bool, bool]) -> list[str]:
    """Use the packaged writer order even when only split submissions are available."""
    from .hook_review.hook_fail_closed import EVIDENCE_DELIVERY

    return next(steps for flags, steps in EVIDENCE_DELIVERY["writer"][phase] if tuple(flags) == facts)


def _transport(
    client: ResidentEvidenceClient,
    phase: str,
    facts: tuple[bool, bool, bool],
    frames: Mapping[str, Mapping[str, object]],
    runtime: NativeRuntimeStatus | None = None,
) -> bool:
    from .hook_review.hook_fail_closed import EVIDENCE_DELIVERY
    from .resident_evidence_client import (
        ResidentEvidenceUnavailableError,
        _BoundWriterRefusalError,
        _PostToolEdgeRequestTooLargeError,
    )

    plan = EVIDENCE_DELIVERY["writer"]
    steps = writer_steps(phase, facts)
    features = frozenset(runtime.capabilities.features) if runtime and runtime.capabilities is not None else frozenset()
    queued = False
    for step in steps:
        if not features.issuperset(plan["requires"].get(step, ())) or not features.isdisjoint(
            plan["excludes"].get(step, ())
        ):
            continue
        feature = plan["features"][step]
        try:
            if runtime is None:
                queued = client._queued(frames[step], required_feature=feature)
            else:
                queued = client._queued(frames[step], required_feature=feature, runtime_status=runtime)
        except _BoundWriterRefusalError:
            raise
        except _PostToolEdgeRequestTooLargeError:
            if step not in plan["bounded"]:
                raise
            continue
        except ResidentEvidenceUnavailableError as error:
            if error.reason != plan["optional"].get(step):
                raise
            continue
        if not queued or step not in plan["advance"]:
            return queued
    return queued


def submit_hook_edge_evidence(
    client: ResidentEvidenceClient,
    *,
    receipt: Mapping[str, object] | None,
    receipt_recorded: bool,
    activity: Mapping[str, object] | None,
    activity_recorded: bool,
) -> bool:
    outstanding = None if receipt_recorded else receipt
    settled = False
    frames: dict[str, Mapping[str, object]] = {
        "receipt": {"action": "submit_native_decision_receipt", "receipt": outstanding},
    }
    if activity is not None:
        harness, payload = activity.get("harness"), activity.get("payload")
        response, settled_value = activity.get("response"), activity.get("settled")
        if not isinstance(harness, str) or not isinstance(payload, Mapping):
            raise TypeError("A hook activity requires a harness and payload mapping.")
        if not isinstance(response, Mapping) or not isinstance(settled_value, bool):
            raise TypeError("A hook activity requires a response mapping and settled flag.")
        settled = settled_value
        activity = {**activity, "response": activity_response(response)}
        fields = {
            "harness": harness,
            "payload": payload,
            "response": activity["response"],
            "settled": settled,
            "receipt_id": receipt.get("decision_id") if receipt is not None else None,
        }
        frames["pre"] = {"action": "submit_pre_tool_activity", **fields}
        frames["final"] = {"action": "submit_final_pre_tool_activity", "receipt": outstanding, **fields}
    frames["edge"] = {
        "action": "submit_hook_edge_evidence",
        "receipt": receipt,
        "receipt_recorded": receipt_recorded,
        "activity": activity,
        "activity_recorded": activity_recorded,
    }
    return _transport(
        client, "pre", (outstanding is not None, activity is not None and not activity_recorded, settled), frames
    )


def submit_post_tool_edge_evidence(
    client: ResidentEvidenceClient,
    *,
    harness: str,
    payload: Mapping[str, object] | None,
    receipt: Mapping[str, object] | None,
    discovery_recorded: bool = False,
) -> bool:
    from .resident_evidence_client import native_runtime_status

    if receipt is None and payload is None:
        return False
    activity: dict[str, object] = {"action": "submit_post_tool_activity"}
    if payload is not None:
        activity.update(harness=harness, event="PostToolUse", payload=dict(payload))
    request = dict(activity)
    if receipt is not None:
        request["receipt"] = dict(receipt)
    frames: dict[str, dict[str, object]] = {name: request for name in ("ack", "resume", "single", "pair", "v2")}
    frames["remaining"] = {**request, "action": "submit_remaining_post_tool_activity"}
    frames["receipt"] = {"action": "submit_native_decision_receipt", "receipt": request.get("receipt")}
    frames["post_ack"] = frames["post"] = activity
    return _transport(
        client, "post", (receipt is not None, payload is not None, discovery_recorded), frames, native_runtime_status()
    )
