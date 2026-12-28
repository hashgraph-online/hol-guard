"""Rust-first routing for one native hook edge's outstanding evidence."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from typing import TypedDict

    from .native_runtime_values import NativeRuntimeStatus
    from .resident_evidence_client import ResidentEvidenceClient

    class _EvidencePlan(TypedDict):
        dispatch: list[list[list[str]]]
        edge: str
        completion: list[str]
        request: list[list[list[dict[str, bool]]]]
        immediate: list[list[list[list[str]]]]
        claimed: list[list[list[str]]]


@dataclass(slots=True)
class PostToolEvidenceAttempt:
    uncertain: bool = False
    activity_submitted: bool = False

    def observe_edge(self, direct: bool, recorded: bool) -> None:
        from .native_hook_availability import offline_availability

        owned = offline_availability()["outage_protocol"]["activity_owned"]
        if owned[int(direct)][int(recorded)]:
            self.activity_submitted = True

    def mark_uncertain(self) -> None:
        self.uncertain = True

    def claim_outage_activity(self, event: str, stamps: Mapping[str, object]) -> bool:
        """Apply the same Rust rule before any outage writer can run or raise."""
        from .native_hook_availability import offline_availability, projected_route

        routes = offline_availability()["outage_delivery"]["activity"]
        context = {"$uncertain": self.uncertain, "$submitted": self.activity_submitted}
        route = projected_route(routes.get(event, routes["*"]), stamps, context)
        self.observe_edge(False, stamps.get("activity_recorded") is True)
        if route != "record":
            return False
        self.activity_submitted = True
        return True


def evidence_plan(event: str) -> _EvidencePlan:
    """Read one native plan for dispatch, immediate writes and the deferred claim."""
    from .hook_review.hook_fail_closed import EVIDENCE_DELIVERY

    rows = EVIDENCE_DELIVERY["worker"]
    return rows.get(event, rows["*"])


def attempt_plan() -> dict[str, Any]:
    from .hook_review.hook_fail_closed import EVIDENCE_DELIVERY

    return EVIDENCE_DELIVERY["attempt"]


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


def writer_profile(runtime: NativeRuntimeStatus | None) -> Mapping[str, Any]:
    from .hook_review.hook_fail_closed import EVIDENCE_DELIVERY

    profiles = EVIDENCE_DELIVERY["writer"]["profiles"]
    features = frozenset(runtime.capabilities.features) if runtime and runtime.capabilities is not None else frozenset()
    flags = [name in features for name in profiles["flags"]]
    return next(routes for mask, routes in profiles["rows"] if mask == flags)


def writer_steps(phase: str, fields: Mapping[str, object], routes: Mapping[str, Any] | None = None) -> list[str]:
    """Use the packaged writer order even when only split submissions are available."""
    from .hook_review.hook_fail_closed import EVIDENCE_DELIVERY

    plan = EVIDENCE_DELIVERY["writer"]
    receipt, activity, flag = plan["facts"]["post" if phase == "fallback" else phase]
    value = fields.get(flag, False)
    if not isinstance(value, bool):
        raise TypeError(f"Expected a boolean for {flag}.")
    facts = [fields[receipt] is not None, fields[activity] is not None, value]
    table = plan if routes is None else routes
    return next(steps for flags, steps in table[phase] if flags == facts)


def submit_writer_frames(
    client: ResidentEvidenceClient,
    steps: list[str],
    groups: Mapping[str, Mapping[str, object]],
    runtime: NativeRuntimeStatus | None = None,
) -> bool:
    from .hook_review.hook_fail_closed import EVIDENCE_DELIVERY
    from .resident_evidence_client import (
        ResidentEvidenceUnavailableError,
        _BoundWriterRefusalError,
        _PostToolEdgeRequestTooLargeError,
    )

    plan = EVIDENCE_DELIVERY["writer"]
    advance = plan["advance"]
    queued = False
    for step in steps:
        feature = plan["features"][step]
        action, names = plan["frames"][step]
        frame = {"action": action}
        for name in names:
            frame.update(groups[name])
        try:
            if runtime is None:
                queued = client._queued(frame, required_feature=feature)
            else:
                queued = client._queued(frame, required_feature=feature, runtime_status=runtime)
        except _BoundWriterRefusalError:
            raise
        except _PostToolEdgeRequestTooLargeError:
            if step not in advance["oversized"]:
                raise
            continue
        except ResidentEvidenceUnavailableError as error:
            if step not in advance["missing"].get(error.reason, ()):
                raise
            continue
        if not queued or step not in advance["queued"]:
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
    from .resident_evidence_dispatch import worker_fields

    settled = False
    fields: dict[str, object] = {}
    if activity is not None:
        harness, payload = activity.get("harness"), activity.get("payload")
        response, settled_value = activity.get("response"), activity.get("settled")
        if not isinstance(harness, str) or not isinstance(payload, Mapping):
            raise TypeError("A hook activity requires a harness and payload mapping.")
        if not isinstance(response, Mapping) or not isinstance(settled_value, bool):
            raise TypeError("A hook activity requires a response mapping and settled flag.")
        settled = settled_value
        activity = {**activity, "response": activity_response(response)}
        fields = worker_fields("linked_activity", **{**activity, "receipt": receipt})
    edge = worker_fields(
        "edge",
        receipt=receipt,
        receipt_recorded=receipt_recorded,
        activity=activity,
        activity_recorded=activity_recorded,
    )
    split = worker_fields("split", **edge)
    return submit_writer_frames(
        client,
        writer_steps("pre", {**split, "settled": settled}),
        {"receipt": {"receipt": split["receipt"]}, "activity": fields, "edge": edge},
    )


def submit_post_tool_edge_evidence(
    client: ResidentEvidenceClient,
    *,
    harness: str,
    payload: Mapping[str, object] | None,
    receipt: Mapping[str, object] | None,
    discovery_recorded: bool = False,
) -> bool:
    from .hook_review.hook_fail_closed import EVIDENCE_DELIVERY
    from .resident_evidence_client import native_runtime_status

    fields = {"receipt": receipt, "payload": payload, "discovery_recorded": discovery_recorded}
    if not writer_steps("post", fields):
        return False
    runtime = native_runtime_status()
    steps = writer_steps("post", fields, writer_profile(runtime))
    event = EVIDENCE_DELIVERY["writer"]["post_event"]
    groups = {
        "activity": {} if payload is None else {"harness": harness, "event": event, "payload": dict(payload)},
        "receipt": {} if receipt is None else {"receipt": dict(receipt)},
    }
    return submit_writer_frames(
        client,
        steps,
        groups,
        runtime,
    )
