"""Encode the daemon hook request for native envelope materialization."""

from __future__ import annotations

import json
import time
from collections.abc import Mapping, Sequence
from pathlib import Path

from .native_hook_availability import _same_field, canonical_harness, offline_availability, projected_route
from .native_payload_facts import HOOK_EXECUTION_ENVIRONMENT_KEY

_MAX_REQUEST_BYTES = 6 * 1024 * 1024
_FRAMES = offline_availability()["resident_transport"]["edge"]["frames"]
_COMPLETION = offline_availability()["pre_tool"]["completion"]


def _completion_fields(stamp: Mapping[str, object], deadline: float | None) -> dict[str, object]:
    """Project a stored stamp without replaying the operation or sending its payload."""
    from .mdm.runtime_request import runtime_answer

    now = time.monotonic()
    if deadline is not None and now >= deadline:
        return {}
    limit = now + _COMPLETION[str(stamp["kind"])]["timeout_ms"] / 1000
    try:
        answer = runtime_answer(
            _COMPLETION["feature"],
            _COMPLETION["command"],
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


def _complete(
    kind: str, rendered: Mapping[str, object], row: Mapping[str, object], deadline: float | None
) -> dict[str, object]:
    from .native_execution import _matches_variant

    reply = dict(rendered)
    spec = _COMPLETION[kind]
    source = row.get(spec["source"])
    if not isinstance(source, dict):
        return reply
    key, output = spec["input"], spec["output"]
    expected = source.get(key)
    wrapper = spec.get("wrapper")
    previous = reply.pop(output, None) if wrapper else None
    if not _matches_variant(source, {key: spec["type"]}, extensible=True):
        return reply
    stamp = spec.get("stamp")
    if wrapper and _same_field(previous, expected):
        fields = {output: previous}
    elif stamp and stamp in source:
        fields = source[stamp]
    else:
        body = {key: expected}
        fields = _completion_fields({"kind": kind, **({wrapper: body} if wrapper else body)}, deadline)
    if isinstance(fields, dict) and fields.keys() == {output} and _same_field(fields[output], expected):
        reply[output] = expected
    return reply


def queued_review_verdict(
    verdict: Mapping[str, object], queued: Mapping[str, object], deadline: float | None
) -> Mapping[str, object]:
    return _complete("queued_review", verdict, queued, deadline)


def completed_harness_response(
    rendered: Mapping[str, object], edge: Mapping[str, object], deadline: float | None = None
) -> dict[str, object]:
    return _complete("transition", rendered, edge, deadline)


def queue_delivery(harness: str, stamp: object, deadline: float | None) -> tuple[str, float] | None:
    """Bind a queue stamp to the Rust channel for its harness, including older clients."""
    plan = offline_availability()["pre_tool"]["queue"]
    channel = plan["channels"].get(canonical_harness(harness), plan["default"])
    if stamp is None:
        if deadline is not None and time.monotonic() >= deadline:
            return None
        reserve = plan["notice_reserve_ms"]
    elif isinstance(stamp, dict) and stamp.get("harness") == harness and stamp.get("channel") == channel:
        reserve = stamp.get("notice_reserve_ms")
    else:
        return None
    if type(reserve) is not int or not 0 < reserve <= plan["max_notice_reserve_ms"]:
        return None
    return channel, reserve / 1000


def handoff_plan(route: object) -> dict[str, object]:
    if not isinstance(route, str):
        return {}
    plan = offline_availability()["pre_tool"]["handoffs"].get(route)
    return plan if isinstance(plan, dict) else {}


def pre_tool_handoff(
    edge: Mapping[str, object], *, recording: bool, workspace: Path | None, deadline: float | None = None
) -> str | None:
    """Read the client stamp or walk the packaged Rust projection for an older client."""
    route = edge.get("worker_handoff")
    if route is None:
        plan = offline_availability()["pre_tool"]
        context = {"$recording": recording, "$workspace": workspace is not None}
        route = projected_route(plan["legacy"], edge, context)
        if deadline is not None and time.monotonic() >= deadline:
            route = projected_route(plan["expired"], edge, context)
    return route if isinstance(route, str) and handoff_plan(route) else None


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
    source_route_supported: bool = False,
    review_facts: bool = False,
    native_envelope: bool = False,
    worker_handoff: bool = False,
    queue_delivery: bool = False,
) -> bytes | None:
    frame = _FRAMES[int(native_envelope)]
    prefix = frame["prefix"][int(worker_handoff)][int(queue_delivery)]
    external = frame["external"][int(source_route_supported)]
    raw_payload = dict(payload)
    caller_context = raw_payload.pop(HOOK_EXECUTION_ENVIRONMENT_KEY, None)
    source: dict[str, object] = {
        "cwd": str(cwd) if cwd is not None else None,
        "home_dir": str(home_dir),
        "guard_home": str(guard_home),
    }
    envelope: dict[str, object] = {
        "schema": frame["schema"],
        # The client strips these flags in wire order before delivery.
        **dict.fromkeys(prefix, True),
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
    elif external is not None:
        source["source_ref_external_allowed"] = canonical_harness(source_route_harness) in external
    else:
        envelope["source_route_harness"] = source_route_harness
    envelope.update({field: snapshot[key] for field, key in frame["snapshot"].items()})
    if recording_only:
        envelope["recording_only"] = True
    if local_cli_rules is not None:
        envelope["local_cli_rules"] = {**local_cli_rules, **(frame["review"] if review_facts else {})}
    if observe_local_cli:
        envelope["observe_local_cli"] = True
    if record_receipt:
        envelope.update(frame["receipt"])
    if record_pre_tool_activity:
        envelope["record_pre_tool_activity"] = True
    if record_activity:
        envelope["record_activity"] = True
    if post_tool_evidence_ack:
        envelope["post_tool_evidence_ack"] = True
    if structured_output_config is not None:
        envelope["structured_output_config"] = dict(structured_output_config)
    if containment_sink is not None:
        sink: dict[str, object] = {"sink_command": list(containment_sink)}
        sink.update(frame["sink"].get(harness, {}))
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
