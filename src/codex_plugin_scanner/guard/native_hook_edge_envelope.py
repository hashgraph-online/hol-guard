"""Encode the daemon hook request for native envelope materialization."""

from __future__ import annotations

import json
import time
from collections.abc import Mapping, Sequence
from pathlib import Path

from .hook_execution_environment import HOOK_EXECUTION_ENVIRONMENT_KEY
from .native_hook_availability import offline_availability

_MAX_REQUEST_BYTES = 6 * 1024 * 1024
QUEUE_FEATURE = "native-hook-queue-delivery-v1"
HANDOFF_FEATURE = "native-hook-edge-handoff-v1"
_COMPLETION_SECONDS = 1.0
# Only a diagnostic probe carries this stamp, and starting the helper alone can
# take longer than a second on an emulated or busy machine.
_TRANSITION_SECONDS = 4.0


def _completion_fields(
    stamp: Mapping[str, object], deadline: float | None, seconds: float = _COMPLETION_SECONDS
) -> dict[str, object]:
    """Project a stored stamp without replaying the operation or sending its payload."""
    from .mdm.runtime_request import runtime_answer

    limit = time.monotonic() + seconds
    try:
        answer = runtime_answer(
            "native-hook-completion-fields-v1",
            "hook-edge-handoff",
            {"completion_fields": stamp},
            deadline=limit if deadline is None else min(limit, deadline),
            bounded_input=True,
            output_limit=_MAX_REQUEST_BYTES,
            allow_bundled_helper=True,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        return {}
    fields = answer.get("fields") if answer else None
    return fields if isinstance(fields, dict) else {}


def queued_review_verdict(
    verdict: Mapping[str, object], queued: Mapping[str, object], deadline: float | None
) -> Mapping[str, object]:
    setup = queued.get("connector_setup")
    if not isinstance(setup, dict):
        return verdict
    reason = setup.get("setup_reason")
    if not isinstance(reason, str):
        return verdict
    fields = setup.get("verdict_fields")
    if "verdict_fields" not in setup:
        fields = _completion_fields({"kind": "queued_review", "setup_reason": reason}, deadline)
    if isinstance(fields, dict) and fields == {"reason": reason}:
        return {**verdict, **fields}
    return verdict


def completed_harness_response(
    rendered: Mapping[str, object], edge: Mapping[str, object], deadline: float | None = None
) -> dict[str, object]:
    response = dict(rendered)
    transition = edge.get("transition_hook_observation")
    if isinstance(transition, dict) and response.get("guard_transition_observation") != transition.get("observation"):
        response.pop("guard_transition_observation", None)
        fields = _completion_fields({"kind": "transition", "transition": transition}, deadline, _TRANSITION_SECONDS)
        if isinstance(fields.get("guard_transition_observation"), dict) and fields == {
            "guard_transition_observation": transition.get("observation")
        }:
            response.update(fields)
    return response


def queue_delivery(harness: str, stamp: object, deadline: float | None) -> tuple[str, float] | None:
    """Decode the client's queue instruction, consulting the bundled client for older edges."""
    if stamp is None:
        from .mdm.runtime_request import runtime_answer

        now = time.monotonic()
        if deadline is not None and now >= deadline:
            return None
        try:
            stamp = runtime_answer(
                QUEUE_FEATURE,
                "hook-edge-handoff",
                {"queue_harness": harness},
                output_limit=1024,
                deadline=now + 0.25 if deadline is None else min(now + 0.25, deadline),
                allow_bundled_helper=True,
            )
        except (OSError, RuntimeError, TypeError, ValueError):
            return None
    if not isinstance(stamp, dict) or stamp.get("harness") != harness:
        return None
    channel = stamp.get("channel")
    reserve = stamp.get("notice_reserve_ms")
    if channel not in ("notice", "live_wait", "ordinary") or type(reserve) is not int or not 0 < reserve <= 60000:
        return None
    return channel, reserve / 1000


def handoff_steps(route: object) -> tuple[str, ...]:
    if not isinstance(route, str):
        return ()
    return tuple(offline_availability()["pre_tool"]["routes"].get(route, ()))


def pre_tool_handoff(
    edge: Mapping[str, object], *, recording: bool, workspace: Path | None, deadline: float | None = None
) -> str | None:
    """Use the bundled projector for an older launcher without replaying the review."""
    route = edge.get("worker_handoff")
    if route is None:
        plan = offline_availability()["pre_tool"]
        now = time.monotonic()

        def expired_route() -> str | None:
            flags = [
                recording is True,
                edge.get("recording_only_response") is True,
                edge.get("local_cli_rule_blocked") is True,
            ]
            return next((action for match, action in plan["expired"] if match == flags), None)

        if deadline is not None and now >= deadline:
            return expired_route()
        from .mdm.runtime_request import runtime_answer

        stamps = plan["stamps"]
        answer = runtime_answer(
            HANDOFF_FEATURE,
            "hook-edge-handoff",
            {"recording": recording, "workspace": workspace is not None, **{k: edge.get(k) for k in stamps}},
            output_limit=1024,
            timeout_seconds=1.0,
            deadline=now + 1.0 if deadline is None else min(deadline, now + 1.0),
            allow_bundled_helper=True,
        )
        # A decoded answer may arrive after the process timeout was computed.
        # Do not start any legacy settlement after the original deadline.
        if deadline is not None and time.monotonic() >= deadline:
            return expired_route()
        route = answer.get("worker_handoff") if answer else None
    return route if isinstance(route, str) and handoff_steps(route) else None


def _encode_hook_envelope(
    *,
    payload: dict[str, object],
    harness: str,
    event: str,
    guard_home: Path,
    home_dir: Path,
    cwd: Path | None,
    source_ref_external_allowed: bool,
    deadline_budget_ms: int,
    snapshot: Mapping[str, object],
    source_route_harness: str | None = None,
    execution_context_supported: bool = False,
    request_id: str | None = None,
    recording_only: bool = False,
    local_cli_rules: Mapping[str, object] | None = None,
    observe_local_cli: bool = False,
    record_receipt: bool = False,
    record_pre_tool_activity: bool = False,
    record_activity: bool = False,
    post_tool_evidence_ack: bool = False,
    structured_output_config: Mapping[str, object] | None = None,
    containment_sink: Sequence[str] | None = None,
    native_sink: bool = False,
    native_envelope: bool = False,
    worker_handoff: bool = False,
    queue_delivery: bool = False,
) -> bytes | None:
    raw_payload = dict(payload)
    caller_context = raw_payload.pop(HOOK_EXECUTION_ENVIRONMENT_KEY, None)
    source: dict[str, object] = {
        "cwd": str(cwd) if cwd is not None else None,
        "home_dir": str(home_dir),
        "guard_home": str(guard_home),
    }
    envelope: dict[str, object] = {
        "schema": "guard-hook-edge-client.v1" if native_envelope else "guard-hook-envelope.v2",
        # The client removes this prefix before delivering to any resident.
        **({"worker_handoff": True} if worker_handoff else {}),
        **({"queue_delivery": True} if worker_handoff and queue_delivery else {}),
        "request_id": request_id,
        "harness": harness,
        "event": event,
        "raw_payload": raw_payload,
        "deadline_budget_ms": deadline_budget_ms,
        # The resident already authenticated and cached the full snapshot at
        # push/startup. Keep the request binding compact so each hook only
        # carries the generation and identity it must match, rather than
        # re-deserializing and re-authenticating the complete policy.
        "policy_snapshot": {
            "generation": snapshot["generation"],
            "policy_digest": snapshot.get("policy_digest"),
            "runtime_identity": snapshot.get("runtime_identity"),
        },
        "source": source,
    }
    if source_route_harness is None:
        source["source_ref_external_allowed"] = source_ref_external_allowed
    else:
        envelope["source_route_harness"] = source_route_harness
    if not native_envelope:
        envelope["policy_generation"] = snapshot["generation"]
    if recording_only:
        envelope["recording_only"] = True
    if local_cli_rules is not None:
        envelope["local_cli_rules"] = dict(local_cli_rules)
    if observe_local_cli:
        envelope["observe_local_cli"] = True
    if record_receipt:
        envelope["record_receipt"] = True
    # Legacy peers need the caller to expand the receipt's activity flags.
    if record_pre_tool_activity or (record_receipt and not native_envelope):
        envelope["record_pre_tool_activity"] = True
    if record_activity or (record_receipt and not native_envelope):
        envelope["record_activity"] = True
    if post_tool_evidence_ack:
        envelope["post_tool_evidence_ack"] = True
    if structured_output_config is not None:
        envelope["structured_output_config"] = dict(structured_output_config)
    if containment_sink is not None:
        sink: dict[str, object] = {"sink_command": list(containment_sink)}
        if native_sink and not native_envelope:
            sink["native_sink"] = True
        envelope["containment_sink"] = sink
    if execution_context_supported and caller_context is not None:
        if not isinstance(caller_context, Mapping):
            return None
        source["execution_environment"] = dict(caller_context)
    try:
        encoded = json.dumps(
            envelope,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode()
    except (TypeError, ValueError):
        return None
    return encoded if len(encoded) <= _MAX_REQUEST_BYTES else None
