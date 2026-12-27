"""Raw hook-envelope bridge to the package-bound Rust edge."""

from __future__ import annotations

import json
import re
import time
import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast

from .native_approval_errors import resident_refusal_code
from .native_execution import _matches_variant
from .native_hook_availability import canonical_harness, offline_availability, offline_event_name
from .native_hook_edge_envelope import _encode_hook_envelope, handoff_steps
from .native_payload_facts import HOOK_EXECUTION_ENVIRONMENT_KEY, current_hook_execution_environment
from .native_resident_client import (
    native_resident_client_failure_code,
    native_resident_client_request,
    record_native_resident_client_failure_code,
)
from .native_runtime import NativeRuntimeStatus, _isolated_environment, native_runtime_status
from .native_runtime_resilience import (
    native_record_resident_failure,
    native_record_resident_success,
)
from .resident_evidence_edge import PostToolEvidenceAttempt, attempt_plan

_EDGE = offline_availability()["resident_transport"]["edge"]
_UNSUPPORTED_EVENT_CODE = "native_hook_event_unsupported"
_FACTS = offline_availability()["payload_facts"]
_PROBE = _EDGE["probe"]


def _rust_probe_request_id(payload: Mapping[str, object]) -> str | None:
    """Return the safe response identity named by a Rust-owned probe."""

    probe = payload.get(_PROBE["field"])
    if not isinstance(probe, Mapping) or probe.get("schema") != _PROBE["schema"]:
        return None
    request_id = probe.get("request_id")
    return request_id if isinstance(request_id, str) and re.fullmatch(_PROBE["request"], request_id) else ""


def _edge_harness(value: str) -> str:
    return str(_EDGE["aliases"].get(value, value))


def _capture_deadline(deadline: float | None) -> tuple[float, int]:
    now = time.monotonic()
    effective_deadline = deadline if deadline is not None else now + _EDGE["default_ms"] / 1000
    budget_ms = max(1, min(_EDGE["max_ms"], int((effective_deadline - now) * 1_000)))
    return effective_deadline, budget_ms


def _native_error_code(payload: object) -> str | None:
    """Accept only the resident's finite error envelope for local diagnostics."""
    return resident_refusal_code(payload)


def review_evidence_parts(
    evidence: Mapping[str, object] | None,
) -> tuple[bool, str | None, str | None, str | None] | None:
    """Decode the policy binding, retry binding and identity checked by the edge."""

    if evidence is None or not any(
        _matches_variant(evidence, fields, optional={"payload_facts": _FACTS["review"]})
        for fields in _FACTS["evidence"]
    ):
        return None
    return cast(
        tuple[bool, str | None, str | None, str | None],
        (evidence["policy_binding_valid"], evidence["binding"], evidence["token"], evidence["once_only_reason"]),
    )


def _decode_edge(
    payload: object, *, worker_handoff: bool = False, queue_delivery: bool = False
) -> dict[str, Any] | None:
    if not isinstance(payload, dict):
        return None
    contract = _EDGE["reply"]
    optional = contract["optional"]
    event_name = payload.get("event_name")
    if worker_handoff and isinstance(event_name, str) and _EDGE["events"].get(event_name, {}).get("tool"):
        steps = handoff_steps(payload.get("worker_handoff"))
        if not steps:
            return None
        optional = {**optional, "worker_handoff": "string"}
        if queue_delivery and steps[0] == "approval":
            optional["queue_delivery"] = "object"
    if not _matches_variant(payload, contract["required"], optional=optional, nullable=contract["nullable"]):
        return None
    if (
        not 0 < len(payload["harness"]) <= contract["max_harness"]
        or not isinstance(payload["receipt"].get("request_id"), str)
        or (payload.get("post_tool_discovery_recorded") is True and event_name != contract["discovery_event"])
        or (
            payload.get("containment_rewrite") is not None and payload["containment_route"] != contract["rewrite_route"]
        )
    ):
        return None
    rule = payload.get("local_cli_rule")
    if rule is not None and not _matches_variant(rule, contract["rule"]):
        return None
    blocked_stamp = payload.get("local_cli_rule_blocked")
    if rule is None:
        if blocked_stamp is not None:
            return None
    elif blocked_stamp != rule["blocked"]:
        return None
    evidence = payload.get("review_evidence")
    if evidence is not None and review_evidence_parts(evidence) is None:
        return None
    return payload


def review_raw_hook_native(
    *,
    payload: dict[str, object],
    harness: str,
    event: str,
    guard_home: Path,
    home_dir: Path,
    cwd: Path | None,
    source_ref_external_allowed: bool,
    observe_mode: bool,
    deadline: float | None,
    source_route_harness: str | None = None,
    policy_snapshot: Mapping[str, object] | None = None,
    runtime_status: NativeRuntimeStatus | None = None,
    request_id: str | None = None,
    local_cli_rules: Mapping[str, object] | None = None,
    observe_local_cli: bool = False,
    record_receipt: bool = False,
    record_activity: bool = False,
    record_pre_tool_activity: bool = False,
    post_tool_evidence: PostToolEvidenceAttempt | None = None,
    structured_output_config: Mapping[str, object] | None = None,
    containment_sink: bool = False,
) -> dict[str, Any] | None:
    """Return a typed Rust edge result, or fail closed without reinterpretation."""
    record_native_resident_client_failure_code(None)
    if request_id is not None and (
        not isinstance(request_id, str) or re.fullmatch(r"[a-z0-9][a-z0-9_.:-]{0,255}", request_id) is None
    ):
        return None
    status = runtime_status if runtime_status is not None else native_runtime_status()
    canonical = offline_event_name({"event": event}, worker=True)
    profile = _EDGE["events"].get(canonical, {})
    required_features = set(_EDGE["required"])
    required_features.update(profile.get("requires", ()))
    normalized_harness = canonical_harness(harness)
    if normalized_harness in offline_availability()["structured"].get(canonical, {}):
        required_features.add(_EDGE["binding"])
    elif structured_output_config is not None:
        required_features.add(_EDGE["view"])
    tool_call = profile.get("tool") is True
    if not tool_call:
        local_cli_rules = None
    review_facts = local_cli_rules is not None and local_cli_rules.get("exact_action_control_digest") is not None
    if local_cli_rules is not None:
        required_features.update(_EDGE["rules"])
        if review_facts:
            required_features.update(_EDGE["review"])
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or not required_features <= set(status.capabilities.features)
    ):
        return None
    supports = {name for name, feature in _EDGE["optional"].items() if feature in status.capabilities.features}
    native_envelope = "envelope" in supports
    if source_route_harness is not None and (not native_envelope or "source" not in supports):
        # Older launchers can only transport the legacy envelope flag.
        source_ref_external_allowed = canonical_harness(source_route_harness) in _EDGE["external"]
        source_route_harness = None
    if local_cli_rules is not None and review_facts and not native_envelope:
        local_cli_rules = {**local_cli_rules, "review_payload_facts": True}
    rust_probe_request_id = _rust_probe_request_id(payload)
    if rust_probe_request_id == "":
        return None
    # Older residents have the envelope field but cannot queue daemon activity
    # from the edge. Leave the request unasked so Python keeps its compatibility
    # fallback instead of sending an unsupported capability.
    record_activity = record_activity and "activity" in supports
    post_tool_evidence_ack = (
        post_tool_evidence is not None
        and attempt_plan()["ack"][int(native_envelope)][int(record_activity)][int(record_receipt)]
        and attempt_plan()["feature"] in status.capabilities.features
    )
    record_pre_tool_activity = record_pre_tool_activity and "pre_activity" in supports
    # Bind this call's answer to this call. Without an id of its own a review
    # can only trust the stream it borrowed to have carried one request at a
    # time; with one, an answer naming a different request -- or naming none --
    # is a desynchronised stream rather than this review's verdict. The id is
    # transport identity: nothing here reads or recomputes the verdict.
    bound_request_id = request_id
    if bound_request_id is None and "request_id" in supports and rust_probe_request_id is None:
        bound_request_id = uuid.uuid4().hex
    deadline_monotonic, deadline_budget_ms = _capture_deadline(deadline)
    if policy_snapshot is None:
        return None
    snapshot = dict(policy_snapshot)
    generation = snapshot.get("generation")
    if isinstance(generation, bool) or not isinstance(generation, int) or generation <= 0:
        return None
    sink_command: tuple[str, ...] | None = None
    if containment_sink and tool_call and cwd is not None:
        # Without a workspace there is no snapshot to write, and the receipt stands.
        from .contained_sink_command import contained_sink_command_prefix

        sink_command = contained_sink_command_prefix()
    execution_context_supported = "context" in supports
    # An absent stamp belongs to a local caller. A worker can explicitly relay
    # None when it did not receive the caller's environment.
    if execution_context_supported and HOOK_EXECUTION_ENVIRONMENT_KEY not in payload:
        context = current_hook_execution_environment(deadline=deadline_monotonic)
        payload = {**payload, HOOK_EXECUTION_ENVIRONMENT_KEY: context}
        _, deadline_budget_ms = _capture_deadline(deadline_monotonic)
    worker_handoff = native_envelope and tool_call and containment_sink and "handoff" in supports
    queue_delivery = bool(worker_handoff and "queue" in supports)
    encoded = _encode_hook_envelope(
        worker_handoff=worker_handoff,
        queue_delivery=queue_delivery,
        payload=payload,
        harness=harness,
        event=event,
        guard_home=guard_home,
        home_dir=home_dir,
        cwd=cwd,
        source_ref_external_allowed=source_ref_external_allowed,
        source_route_harness=source_route_harness,
        deadline_budget_ms=deadline_budget_ms,
        snapshot=snapshot,
        execution_context_supported=execution_context_supported,
        request_id=bound_request_id,
        recording_only=observe_mode,
        local_cli_rules=local_cli_rules,
        observe_local_cli=observe_local_cli,
        record_receipt=record_receipt,
        record_activity=record_activity,
        record_pre_tool_activity=record_pre_tool_activity,
        post_tool_evidence_ack=post_tool_evidence_ack,
        structured_output_config=structured_output_config,
        containment_sink=sink_command,
        # Cursor's route probe may name the runtime's own sink, which this
        # daemon admits on `beforeShellExecution` (`cursor_shell_route`).
        native_sink=harness == "cursor",
        native_envelope=native_envelope,
    )
    if encoded is None:
        return None
    try:
        output = native_resident_client_request(
            executable=status.identity.path,
            guard_home=guard_home,
            environment=_isolated_environment(),
            payload=encoded,
            deadline_monotonic=deadline_monotonic + (_EDGE["rule_seconds"] if local_cli_rules is not None else 0.0),
            raw_hook_envelope=True,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        if not post_tool_evidence_ack:
            raise
        output = None
    if output is None:
        if (
            post_tool_evidence_ack
            and post_tool_evidence is not None
            and native_resident_client_failure_code() not in attempt_plan()["before_send"]
        ):
            post_tool_evidence.mark_uncertain()
        native_record_resident_failure(
            status.identity.sha256,
            guard_home,
            reason="native_hook_edge_unavailable",
        )
        return None
    error_code: str | None = None
    try:
        response_payload = json.loads(output)
        error_code = _native_error_code(response_payload)
        if error_code == _UNSUPPORTED_EVENT_CODE:
            # A lifecycle event the edge does not review. The resident
            # answered, so this neither counts against its health nor proves it.
            return None
        if error_code is not None:
            record_native_resident_client_failure_code(error_code)
        decoded = _decode_edge(response_payload, worker_handoff=worker_handoff, queue_delivery=queue_delivery)
    except (UnicodeDecodeError, json.JSONDecodeError):
        decoded = None
    expected_request_id = bound_request_id if bound_request_id is not None else rust_probe_request_id
    if (
        decoded is None
        or decoded.get("event_name") != canonical
        or _edge_harness(decoded["harness"]) != _edge_harness(normalized_harness)
        or (
            expected_request_id is not None
            and (
                decoded.get("request_id") != expected_request_id
                or decoded["receipt"]["request_id"] != expected_request_id
            )
        )
    ):
        if (
            post_tool_evidence_ack
            and post_tool_evidence is not None
            and error_code not in attempt_plan()["before_write"]
        ):
            post_tool_evidence.mark_uncertain()
        native_record_resident_failure(
            status.identity.sha256,
            guard_home,
            reason="native_hook_edge_invalid_response",
        )
        return None
    native_record_resident_success(status.identity.sha256, guard_home)
    return decoded


__all__ = ["review_raw_hook_native"]
