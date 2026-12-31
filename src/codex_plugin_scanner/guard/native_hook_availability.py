"""Rust-owned hook availability transport and bounded outage responses."""

from __future__ import annotations

import json
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from threading import Lock
from time import monotonic
from typing import Any, TypedDict

_DISPATCH = "worker_dispatch"
_RUNTIME_HARNESS_QUERY = "runtime_harness_query"
_RUNTIME_HARNESS_VALUES = "runtime_harness_values"
_RUNTIME_AVAILABILITY_CACHE: dict[tuple[tuple[str, str], ...], dict[str, object]] = {}
_RUNTIME_AVAILABILITY_LOCK = Lock()
_OFFLINE_AVAILABILITY: dict[str, Any] = json.loads(
    (Path(__file__).resolve().parent / "contracts" / "hook-offline-availability.v1.json").read_text(encoding="utf-8")
)
_OUTAGE = _OFFLINE_AVAILABILITY["outage_protocol"]


@lru_cache(maxsize=1)
def offline_removal() -> dict[str, Any]:
    """Read the packaged gate without loading the removal sweep or its transport."""
    path = Path(__file__).with_name("contracts") / "hook-removal-offline.v1.json"
    contract: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    if contract.get("schema") != "hook-removal-offline.v1":
        raise ValueError("invalid offline removal contract")
    return contract


def offline_availability() -> dict[str, Any]:
    """Read the packaged plan without importing the resident or probing its capabilities."""
    return _OFFLINE_AVAILABILITY


def _same_field(left: object, right: object) -> bool:
    # Python equality conflates nested booleans and integers on the wire.
    if type(left) is not type(right):
        return False
    try:
        return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)
    except (ValueError, TypeError, RecursionError):
        return False


def projected_value(tree: object, stamps: Mapping[str, object], context: Mapping[str, bool]) -> object:
    """Walk a packaged Rust decision tree, keeping caller facts separate from wire stamps."""
    while isinstance(tree, list):
        field, accepted, yes, no = tree
        value = context.get(field) if field.startswith("$") else stamps.get(field)
        # JSON booleans are distinct from 0 and 1 in the Rust projector.
        tree = yes if any(type(value) is type(item) and value == item for item in accepted) else no
    return tree


def projected_route(tree: object, stamps: Mapping[str, object], context: Mapping[str, bool]) -> str | None:
    route = projected_value(tree, stamps, context)
    return route if isinstance(route, str) else None


def offline_event_name(payload: Mapping[str, object], *, worker: bool = False) -> str:
    """Preserve a caller's wire label when Rust itself is unavailable."""

    for key in offline_availability()["event_fields"]:
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            stripped = value.strip()
            compact = stripped.lower().replace("_", "").replace("-", "")
            aliases = offline_availability()["worker_aliases" if worker else "wire_aliases"]
            return str(aliases.get(compact, stripped))
    return str(offline_availability()["default_event"])


def _runtime_availability(payload: Mapping[str, object], *, deadline: float | None = None) -> dict[str, object] | None:
    """Decode the standalone Rust availability projection."""

    from .mdm.runtime_request import runtime_answer

    request = {key: payload[key] for key in offline_availability()["event_fields"] if key in payload}
    cache_key = None
    for key in (_DISPATCH, _RUNTIME_HARNESS_QUERY, _RUNTIME_HARNESS_VALUES):
        if key in payload:
            request[key] = payload[key]
    if not any(key in request for key in (_DISPATCH, _RUNTIME_HARNESS_QUERY, _RUNTIME_HARNESS_VALUES)):
        cache_key = tuple((key, value) for key, value in request.items() if isinstance(value, str))
        with _RUNTIME_AVAILABILITY_LOCK:
            cached = _RUNTIME_AVAILABILITY_CACHE.get(cache_key)
        if cached is not None:
            return dict(cached)
    # Event-only binaries silently ignore both harness overrides and worker
    # routes. Require the verified routing helper for every non-event query.
    route_features = (offline_availability()["worker_route_feature"],) if cache_key is None else ()
    if _DISPATCH in request:
        route_features = ("hook-worker-dispatch-v1",)
    answer = runtime_answer(
        _OUTAGE["facts_feature"],
        _OUTAGE["facts_command"],
        request,
        extra_features=route_features,
        output_limit=_OUTAGE["limit"],
        timeout_seconds=_OUTAGE["seconds"],
        deadline=deadline,
        allow_bundled_helper=True,
    )
    if not isinstance(answer, Mapping):
        return None
    result = dict(answer)
    if cache_key is not None:
        with _RUNTIME_AVAILABILITY_LOCK:
            _RUNTIME_AVAILABILITY_CACHE[cache_key] = result
    return result


def _native_availability(
    payload: Mapping[str, object], *, guard_home: Path | None, deadline: float | None
) -> dict[str, object] | None:
    """Ask Rust for availability, using the resident before standalone transport."""

    from .native_hook_render import native_hook_availability

    if guard_home is not None:
        resident = native_hook_availability(payload, guard_home=guard_home, deadline=deadline)
        if isinstance(resident, Mapping):
            # Old residents can answer event queries without understanding
            # dispatch. Only retry the read-only projection on that omission.
            if _DISPATCH in payload:
                if _DISPATCH in resident:
                    return dict(resident)
            elif (
                not (_RUNTIME_HARNESS_QUERY in payload or _RUNTIME_HARNESS_VALUES in payload)
                or "runtime_harness" in resident
            ):
                return dict(resident)
    return _runtime_availability(payload, deadline=deadline)


def native_runtime_harness_query(query: str, *, guard_home: Path, deadline: float) -> dict[str, object] | None:
    """Project the override carried by an older daemon's authenticated request."""
    return _native_availability({_RUNTIME_HARNESS_QUERY: query}, guard_home=guard_home, deadline=deadline)


class UnavailableReasonFields(TypedDict, total=False):
    reason: str
    prompt_reason: str
    failure_code: str


def unavailable_reason_fields(
    reason: str | None, failure_code: str | None, deadline: float | None
) -> UnavailableReasonFields:
    """Encode the outage for the installed Rust runtime's request version."""
    from .native_runtime import native_runtime_status

    plan = offline_availability()
    protocol = plan["outage_protocol"]
    if not reason and failure_code is not None and failure_code in protocol["failures"]:
        now = monotonic()
        probe_deadline = now + protocol["probe_ms"] / 1000
        if deadline is not None:
            probe_deadline = min(deadline, probe_deadline)
        if probe_deadline > now:
            # Missing this optional feature must not delay the renderer's own probe.
            capabilities = native_runtime_status(
                deadline_monotonic=probe_deadline, backoff_on_probe_failure=False
            ).capabilities
            if capabilities is not None and protocol["failure_feature"] in capabilities.features:
                return {"failure_code": failure_code}
        # Older launchers need the repair message as literal text.
        reason = protocol["failures"][failure_code]
    if reason and reason != plan["reason"]:
        return {"reason": reason, "prompt_reason": reason}
    return {}


def outage_request(
    payload: Mapping[str, object],
    writing: bool,
    watch_continue: bool,
    **fields: str | None,
) -> dict[str, object]:
    """Encode both transports from the packaged Rust request specification."""
    spec = _OUTAGE["request"]
    keys = spec["payload"][int(writing)]
    request: dict[str, object] = {
        "payload": dict(payload)
        if keys is None
        else {key: value for key in keys if isinstance(value := payload.get(key), str)}
    }
    request.update((key, fields[key]) for key in spec["text"] if fields.get(key) is not None)
    if watch_continue:
        request["watch_continue"] = True
    return request


def standalone_unavailable_event(
    payload: Mapping[str, object],
    harness: str,
    *,
    deadline: float | None,
    include_structured_outage: bool = False,
    reason_code: str | None = None,
    reason: str | None = None,
    prompt_reason: str | None = None,
    failure_code: str | None = None,
    watch_continue: bool = False,
) -> dict[str, object] | None:
    """Render an outage response without the resident or tool contents."""
    from .mdm.runtime_request import runtime_answer

    request = outage_request(
        payload,
        False,
        watch_continue,
        reason_code=reason_code,
        reason=reason,
        prompt_reason=prompt_reason,
        failure_code=failure_code,
    )
    request["harness"] = harness
    protocol = offline_availability()["outage_protocol"]
    attempts = protocol["attempts"][int(include_structured_outage)]
    if len(attempts) > 1:
        local_deadline = monotonic() + protocol["seconds"]
        deadline = local_deadline if deadline is None else min(deadline, local_deadline)
    for feature, fields in attempts:
        response = runtime_answer(
            feature,
            protocol["command"],
            {**request, **fields},
            output_limit=protocol["limit"],
            timeout_seconds=protocol["seconds"],
            deadline=deadline,
            allow_bundled_helper=True,
        )
        if response is not None:
            return response
    return None


def standalone_queue_failure(harness: str, *, deadline: float | None) -> dict[str, object] | None:
    return _standalone_unavailable_response(
        "native-hook-review-queue-failure-v1",
        {"kind": "review_queue_failed", "harness": harness},
        deadline=deadline,
    )


def standalone_fail_closed_verdict(
    harness: str,
    verdict: Mapping[str, object],
    *,
    approval_url: str | None,
    deadline: float | None,
) -> dict[str, object] | None:
    """Render a fixed deny without a running resident."""
    request: dict[str, object] = {
        "harness": harness,
        "verdict": {
            key: value
            for key in ("decision", "minimum_action", "reason", "reason_code")
            if isinstance(value := verdict.get(key), str)
        },
    }
    if approval_url:
        request["approval_url"] = approval_url
    return _standalone_unavailable_response(_OUTAGE["verdict_feature"], request, deadline=deadline)


def _standalone_unavailable_response(
    feature: str, request: Mapping[str, object], *, deadline: float | None
) -> dict[str, object] | None:
    from .mdm.runtime_request import runtime_answer

    now = monotonic()
    if deadline is not None and now >= deadline:
        return None
    probe_deadline = now + _OUTAGE["standalone_ms"] / 1000
    return runtime_answer(
        feature,
        _OUTAGE["command"],
        request,
        output_limit=_OUTAGE["limit"],
        deadline=probe_deadline if deadline is None else min(deadline, probe_deadline),
        bounded_input=True,
        allow_bundled_helper=True,
    )


def canonical_hook_event_name(
    payload: Mapping[str, object],
    *,
    guard_home: Path | None = None,
    deadline: float | None = None,
) -> str:
    """Read the Rust-projected event without sending tool arguments or results."""

    fields = {key: payload[key] for key in offline_availability()["event_fields"] if key in payload}
    native = _native_availability(fields, guard_home=guard_home, deadline=deadline)
    event = native.get("event_name") if native is not None else None
    return event if isinstance(event, str) and event else offline_event_name(fields)


def canonical_harness(harness: str) -> str:
    """Form the lookup key shared by the packaged Rust routing tables."""
    return harness.strip().lower().replace("_", "-")


def native_worker_dispatch(
    payload: Mapping[str, object],
    *,
    guard_home: Path,
    deadline: float | None,
    default: str,
    harness: str | None,
    event: str | None,
    route: str | None = None,
    uncertain: bool = False,
    claim: bool = True,
    values: list[str] | None = None,
) -> dict[str, Any]:
    """Project the call in Rust without forwarding tool input, environment or results."""
    # The daemon already selected a route. Read its packaged delivery row
    # without adding a resident round trip to every pre- and post-tool call.
    if event and route and (harness is not None or not values):
        row = offline_availability()["worker_routes"].get(route)
        if row and row["calls"][int(uncertain)] == "review":
            return {
                "harness": harness or default,
                "event": event,
                "route": route,
                "call": "review",
                "claim": claim and row["claim"] is True,
            }
    request = {key: payload[key] for key in offline_availability()["event_fields"] if key in payload}
    metadata: dict[str, object] = {
        "default": default,
        "harness": harness,
        "event": event,
        "route": route,
        "uncertain": uncertain,
        "claim": claim,
    }
    tool = payload.get("tool_name")
    if isinstance(tool, str) and len(tool.strip()) <= _OUTAGE["tool_name_chars"]:
        metadata["tool_name"] = tool.strip()
    if harness is None and values:
        request[_RUNTIME_HARNESS_VALUES] = values
    request[_DISPATCH] = metadata
    result = _native_availability(request, guard_home=guard_home, deadline=deadline)
    plan = result.get(_DISPATCH) if result else None
    if not isinstance(plan, dict) or type(plan.get("claim")) is not bool:
        return {}
    if not all(isinstance(plan.get(key), str) and plan[key] for key in ("event", "route", "call", "harness")):
        return {}
    if plan["call"] == "permission":
        expected = (
            offline_availability()["stateless_permission"]
            .get(plan["event"], {})
            .get(canonical_harness(plan["harness"]))
        )
        if not isinstance(expected, dict) or not _same_field(plan.get("response"), expected):
            return {}
    return plan


def native_worker_event_route(
    payload: Mapping[str, object],
    *,
    harness: str,
    event_name: str | None,
    guard_home: Path,
    deadline: float | None,
) -> tuple[str | None, str | None, dict[str, object] | None]:
    plan = native_worker_dispatch(
        payload, default=harness, harness=harness, event=event_name, guard_home=guard_home, deadline=deadline
    )
    return plan.get("event"), plan.get("route"), plan.get("response") if plan.get("call") == "permission" else None


def native_render_fail_closed_response(
    harness: str,
    event_name: str,
    *,
    reason: str,
    reason_code: str,
    prompt_reason: str | None = None,
    missing_worker: bool = False,
    guard_home: Path | None = None,
    deadline: float | None = None,
) -> dict[str, object] | None:
    """Render a fixed outage response with the resident or standalone runtime."""

    from .native_hook_render import native_render_cli

    params: dict[str, object] = {
        "event_name": event_name,
        "reason": reason,
        "reason_code": reason_code,
        "prompt_reason": prompt_reason,
    }
    if missing_worker:
        params["missing_worker"] = True
        params["delivery"] = True
    rendered = native_render_cli("availability_response", harness, params, guard_home=guard_home, deadline=deadline)
    response = rendered[1] if rendered is not None and rendered[0] == "document" else None
    if missing_worker:
        # Earlier residents return an unassembled overlay. Ask the verified
        # renderer for the complete answer without replaying the action.
        delivery = response.get("delivery") if response is not None else None
        if not isinstance(delivery, dict):
            document = _standalone_unavailable_response(
                _OUTAGE["delivery_feature"], {"harness": harness, **params}, deadline=deadline
            )
            delivery = document.get("delivery") if document is not None else None
        return delivery if isinstance(delivery, dict) else None
    if response is None:
        response = _standalone_unavailable_response(
            _OUTAGE["response_feature"], {"harness": harness, **params}, deadline=deadline
        )
    return response


def availability_harness_response(
    *,
    harness: str,
    event_name: str,
    reason_code: str,
    reason: str,
    prompt_reason: str | None = None,
    missing_worker: bool = False,
    guard_home: Path | None = None,
    deadline: float | None = None,
) -> dict[str, object]:
    """Deliver the native response or use the fixed envelope during a full outage."""

    response = native_render_fail_closed_response(
        harness,
        event_name,
        reason=reason,
        reason_code=reason_code,
        prompt_reason=prompt_reason,
        missing_worker=missing_worker,
        guard_home=guard_home,
        deadline=deadline,
    )
    if response is not None:
        return response
    from .hook_review.hook_fail_closed import fail_closed_response

    return fail_closed_response(
        harness,
        event_name,
        reason=reason,
        reason_code=reason_code,
        prompt_reason=prompt_reason,
        missing_worker=missing_worker,
    )


__all__ = [
    "availability_harness_response",
    "canonical_hook_event_name",
    "native_worker_event_route",
]
