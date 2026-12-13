"""Rust-first routing for one native hook edge's outstanding evidence."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import TYPE_CHECKING

from .native_post_tool_evidence import POST_TOOL_EVIDENCE_ACK_FEATURE

_POST_TOOL_DISCOVERY_HANDOFF_FEATURE = "hook-post-tool-discovery-handoff-v1"

if TYPE_CHECKING:
    from .resident_evidence_client import ResidentEvidenceClient


def activity_response(response: Mapping[str, object]) -> dict[str, object]:
    return {key: response[key] for key in ("policy_action", "prompted", "approval_reuse_status") if key in response}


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


def submit_hook_edge_evidence(
    client: ResidentEvidenceClient,
    *,
    receipt: Mapping[str, object] | None,
    receipt_recorded: bool,
    activity: Mapping[str, object] | None,
    activity_recorded: bool,
) -> bool:
    """Queue the edge's outstanding evidence in Rust order.

    The combined operation is the resident's normal path. A resident whose
    advertised writer predates that operation gets the same receipt-before-
    activity ordering through its older operations. This compatibility belongs
    to the client protocol boundary, so hook workers do not select writer
    generations or replay individual parts.
    """
    from .resident_evidence_client import (
        _EDGE_EVIDENCE_FEATURE,
        ResidentEvidenceUnavailableError,
    )

    activity_harness: str | None = None
    activity_payload: Mapping[str, object] | None = None
    normalized_response: Mapping[str, object] | None = None
    activity_settled = False
    if activity is not None:
        harness = activity.get("harness")
        payload = activity.get("payload")
        response = activity.get("response")
        settled = activity.get("settled")
        if not isinstance(harness, str) or not isinstance(payload, Mapping):
            raise TypeError("A hook activity requires a harness and payload mapping.")
        if not isinstance(response, Mapping) or not isinstance(settled, bool):
            raise TypeError("A hook activity requires a response mapping and settled flag.")
        activity_harness = harness
        activity_payload = payload
        normalized_response = activity_response(response)
        activity_settled = settled
        activity = {
            **activity,
            "response": normalized_response,
        }
    try:
        return client._queued(
            {
                "action": "submit_hook_edge_evidence",
                "receipt": receipt,
                "receipt_recorded": receipt_recorded,
                "activity": activity,
                "activity_recorded": activity_recorded,
            },
            required_feature=_EDGE_EVIDENCE_FEATURE,
        )
    except ResidentEvidenceUnavailableError as error:
        if error.reason != "resident_evidence_client_hook_edge_evidence_feature_missing":
            raise

    outstanding_receipt = None if receipt_recorded else receipt
    if activity is None or activity_recorded:
        if outstanding_receipt is None:
            return False
        return client.submit_native_decision_receipt(receipt=outstanding_receipt)

    assert activity_harness is not None
    assert activity_payload is not None
    assert normalized_response is not None
    receipt_id = receipt.get("decision_id") if receipt is not None else None
    if activity_settled:
        try:
            return client.submit_final_pre_tool_activity(
                harness=activity_harness,
                payload=activity_payload,
                response=normalized_response,
                settled=True,
                receipt=outstanding_receipt,
                receipt_id=receipt_id,
            )
        except ResidentEvidenceUnavailableError as error:
            if error.reason != "resident_evidence_client_final_pre_tool_feature_missing":
                raise

    if outstanding_receipt is not None and not client.submit_native_decision_receipt(receipt=outstanding_receipt):
        return False
    return client.submit_pre_tool_activity(
        harness=activity_harness,
        payload=activity_payload,
        response=normalized_response,
        settled=activity_settled,
        receipt_id=receipt_id,
    )


def submit_post_tool_edge_evidence(
    client: ResidentEvidenceClient,
    *,
    harness: str,
    payload: Mapping[str, object] | None,
    receipt: Mapping[str, object] | None,
    discovery_recorded: bool = False,
) -> bool:
    from .resident_evidence_client import (
        _POST_TOOL_EDGE_FEATURE,
        _POST_TOOL_EDGE_V2_FEATURE,
        _POST_TOOL_SINGLE_ROUTE_FEATURE,
        ResidentEvidenceUnavailableError,
        _PostToolEdgeRequestTooLargeError,
        native_runtime_status,
    )

    if receipt is None and payload is None:
        return False
    request: dict[str, object] = {"action": "submit_post_tool_activity"}
    if receipt is not None:
        request["receipt"] = dict(receipt)
    if payload is not None:
        request.update(harness=harness, event="PostToolUse", payload=dict(payload))

    runtime = native_runtime_status()
    if runtime.capabilities is not None and POST_TOOL_EVIDENCE_ACK_FEATURE in runtime.capabilities.features:
        if _POST_TOOL_DISCOVERY_HANDOFF_FEATURE in runtime.capabilities.features:
            try:
                return client._queued(
                    {**request, "discovery_recorded": discovery_recorded},
                    required_feature=POST_TOOL_EVIDENCE_ACK_FEATURE,
                    runtime_status=runtime,
                )
            except _PostToolEdgeRequestTooLargeError:
                # Only a local size refusal can retry with the smaller legacy wire.
                pass
        modern_request = request
        if discovery_recorded and payload is not None:
            modern_request = {**request, "action": "submit_remaining_post_tool_activity"}
        try:
            return client._queued(
                modern_request, required_feature=POST_TOOL_EVIDENCE_ACK_FEATURE, runtime_status=runtime
            )
        except _PostToolEdgeRequestTooLargeError:
            # The size refusal precedes transport. A missing or unbound reply
            # never takes the compatibility path.
            pass
    if discovery_recorded and payload is not None:
        # The older activity action would repeat discovery. Only the
        # outstanding receipt has a safe legacy submission.
        return receipt is not None and client.submit_native_decision_receipt(receipt)
    if (
        (receipt is None or payload is None)
        and runtime.capabilities is not None
        and _POST_TOOL_SINGLE_ROUTE_FEATURE in runtime.capabilities.features
    ):
        try:
            return client._queued(request, required_feature=_POST_TOOL_SINGLE_ROUTE_FEATURE, runtime_status=runtime)
        except _PostToolEdgeRequestTooLargeError:
            if receipt is not None:
                return client.submit_native_decision_receipt(receipt)
    if receipt is None:
        assert payload is not None
        return client.submit_post_tool_activity(harness=harness, event="PostToolUse", payload=payload)
    feature = _POST_TOOL_EDGE_V2_FEATURE if payload is None else _POST_TOOL_EDGE_FEATURE
    try:
        return client._queued(request, required_feature=feature, runtime_status=runtime)
    except ResidentEvidenceUnavailableError as error:
        if error.reason not in {
            "resident_evidence_client_post_tool_edge_feature_missing",
            "resident_evidence_client_post_tool_edge_request_too_large",
        }:
            raise
    # These refusals occur before transport. A lost reply may have recorded
    # evidence already, so it must never cause a split submission.
    if payload is None:
        return client.submit_native_decision_receipt(receipt)
    try:
        client.submit_native_decision_receipt(receipt)
    finally:
        queued = client.submit_post_tool_activity(harness=harness, event="PostToolUse", payload=payload)
    return queued
