"""Encode the daemon hook request for native envelope materialization."""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .native_hook_availability import _same_field, offline_availability, projected_route
from .native_payload_facts import HOOK_EXECUTION_ENVIRONMENT_KEY
from .native_stdio import NestedExchange, Responder, driver_exchange

_MAX_REQUEST_BYTES = 6 * 1024 * 1024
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
    from .native_hook_adapter import _CLIENT

    now = time.monotonic()
    limit = now + 1 if deadline is None else deadline
    if limit <= now:
        return None
    facts: dict[str, object] = {"delivery": {"harness": harness, "stamp": stamp, "expired": False}}
    result = driver_exchange(_CLIENT, limit, facts, lambda _: None)
    channel = result.get("channel") if isinstance(result, dict) else None
    return (channel["channel"], channel["notice_reserve_ms"] / 1000) if isinstance(channel, dict) else None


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


def edge_projection(
    request: dict[str, object],
    nested: NestedExchange | None,
    deadline: float | None,
    respond: Responder = lambda _: None,
) -> dict[str, Any]:
    from .native_hook_direct import _DRIVER

    limit = deadline if deadline is not None else time.monotonic() + 5
    return driver_exchange(_DRIVER, limit, request, respond, nested=nested) or {}


def _encode_hook_envelope(
    *,
    payload: dict[str, object],
    harness: str,
    event: str,
    guard_home: Path,
    home_dir: Path,
    cwd: Path | None,
    snapshot: Mapping[str, object],
    nested: NestedExchange | None = None,
    deadline: float | None = None,
    **fields: object,
) -> bytes | None:
    """Keep the raw payload's key order and number spelling out of the planning RPC."""
    raw = dict(payload)
    context = raw.pop(HOOK_EXECUTION_ENVIRONMENT_KEY, None)
    inputs = {
        **fields,
        "context": context if fields.get("execution_context_supported") else None,
        "cwd": str(cwd) if cwd is not None else None,
        "home_dir": str(home_dir),
        "guard_home": str(guard_home),
        "snapshot": {key: snapshot.get(key) for key in ("generation", "policy_digest", "runtime_identity")},
        "harness": harness,
        "event": event,
    }
    request: dict[str, object] = {"envelope": inputs}
    try:
        plan = edge_projection(request, nested, deadline)
        return encode_frame_payload(plan, raw)
    except (TypeError, ValueError, RuntimeError, OSError):
        return None


def encode_frame_payload(plan: dict[str, Any], raw: dict[str, object]) -> bytes | None:
    try:
        header, maximum = plan["header"], plan["limit"]
        if not isinstance(header, str) or type(maximum) is not int:
            return None
        encoded = (header + json.dumps(raw, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "}").encode()
        return encoded if len(encoded) <= min(_MAX_REQUEST_BYTES, maximum) else None
    except (KeyError, TypeError, ValueError, RecursionError):
        return None
