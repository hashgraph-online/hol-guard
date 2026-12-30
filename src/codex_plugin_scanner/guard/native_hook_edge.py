"""Raw hook-envelope bridge to the package-bound Rust edge."""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path
from typing import Any, cast

from .native_approval_errors import resident_refusal_code
from .native_execution import _matches_variant
from .native_hook_availability import offline_availability
from .native_hook_edge_envelope import _encode_hook_envelope as _encode_hook_envelope
from .native_hook_edge_envelope import edge_projection, encode_frame_payload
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
from .native_stdio import NestedExchange
from .resident_evidence_edge import PostToolEvidenceAttempt

_EDGE = offline_availability()["resident_transport"]["edge"]
_FACTS = offline_availability()["payload_facts"]
_PROBE = _EDGE["probe"]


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
    options = {"worker_handoff": worker_handoff, "queue_delivery": queue_delivery}
    admitted = {"event": payload.get("event_name"), "options": options}
    check = {"edge": payload, "admitted": admitted, "harness": payload.get("harness")}
    return payload if edge_projection({"inspect": check}, None, None).get("accepted") is True else None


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
    nested: NestedExchange | None = None,
) -> dict[str, Any] | None:
    """Return a typed Rust edge result, or fail closed without reinterpretation."""
    record_native_resident_client_failure_code(None)
    status = runtime_status if runtime_status is not None else native_runtime_status()
    if not status.available or not status.compatible or status.identity is None or status.capabilities is None:
        return None
    if policy_snapshot is None:
        return None
    deadline_monotonic, _ = _capture_deadline(deadline)
    snapshot = dict(policy_snapshot)
    facts = {
        "features": list(status.capabilities.features),
        "harness": harness,
        "event": event,
        "configured": structured_output_config is not None,
        "local": local_cli_rules is not None,
        "digest": local_cli_rules is not None and local_cli_rules.get("exact_action_control_digest") is not None,
        "containment": containment_sink,
        "generation": snapshot.get("generation"),
        "request_id": request_id,
        "probe": payload.get(_PROBE["field"]),
        "activity": record_activity,
        "receipt": record_receipt,
        "pre_activity": record_pre_tool_activity,
        "evidence": post_tool_evidence is not None,
        "cwd": str(cwd) if cwd is not None else None,
        "home_dir": str(home_dir),
        "guard_home": str(guard_home),
        "source_ref_external_allowed": source_ref_external_allowed,
        "source_route_harness": source_route_harness,
        "snapshot": {key: snapshot.get(key) for key in ("generation", "policy_digest", "runtime_identity")},
        "recording_only": observe_mode,
        "observe_local_cli": observe_local_cli,
        "structured_output_config": structured_output_config,
    }
    executable = status.identity.path
    sent = tracked = False
    response_payload: Any = None
    refusal: str | None = None

    def perform(step: dict[str, Any]) -> dict[str, object] | None:
        nonlocal sent, tracked, response_payload, refusal
        if sent or time.monotonic() >= deadline_monotonic:
            return None
        if step["op"] == "capture":
            from .native_caller import contained_sink_command_prefix

            sink = None
            if step["sink"]:
                with suppress(RuntimeError, OSError):
                    sink = contained_sink_command_prefix(deadline=deadline_monotonic)
            context = payload.get(HOOK_EXECUTION_ENVIRONMENT_KEY)
            if step["context"] and HOOK_EXECUTION_ENVIRONMENT_KEY not in payload:
                context = current_hook_execution_environment(deadline=deadline_monotonic)
            return {
                "ok": True,
                "context": context if step["context"] else None,
                "sink": sink,
                "rules": local_cli_rules if step["rules"] else None,
                "budget": _capture_deadline(deadline_monotonic)[1],
            }
        if step["op"] != "transmit":
            return None
        raw = dict(payload)
        raw.pop(HOOK_EXECUTION_ENVIRONMENT_KEY, None)
        encoded = encode_frame_payload(step["frame"], raw)
        if encoded is None or time.monotonic() >= deadline_monotonic:
            return None
        tracked = step["track"] is True
        sent = True
        output = native_resident_client_request(
            executable=executable,
            guard_home=guard_home,
            environment=_isolated_environment(),
            payload=encoded,
            deadline_monotonic=deadline_monotonic + step["extra"],
            raw_hook_envelope=True,
        )
        if output is not None:
            with suppress(UnicodeDecodeError, json.JSONDecodeError):
                response_payload = json.loads(output)
            refusal = resident_refusal_code(response_payload)
        return {
            "ok": True,
            "edge": response_payload,
            "missing": output is None,
            "error": native_resident_client_failure_code() if output is None else refusal,
        }

    def forward(step: dict[str, Any]) -> dict[str, object]:
        try:
            return perform(step) or {"ok": False}
        except (OSError, RuntimeError, TypeError, ValueError):
            return {"ok": False}

    try:
        limit = deadline_monotonic + (_EDGE["rule_seconds"] if local_cli_rules is not None else 0)
        result = edge_projection({"raw": facts}, nested, limit, forward)
    except (OSError, RuntimeError, TypeError, ValueError):
        result = {}
    if not sent or result.get("unsupported") is True:
        return None
    if refusal is not None:
        record_native_resident_client_failure_code(refusal)
    if result.get("accepted") is True and isinstance(response_payload, dict):
        native_record_resident_success(status.identity.sha256, guard_home)
        return response_payload
    if tracked and post_tool_evidence is not None and result.get("uncertain") is not False:
        post_tool_evidence.mark_uncertain()
    native_record_resident_failure(
        status.identity.sha256, guard_home, reason=result.get("failure", "native_hook_edge_invalid_response")
    )
    return None


__all__ = ["review_raw_hook_native"]
