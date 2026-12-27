"""Resident bridge for the ``hook_render`` op.

Rust renders every harness hook response. The edge decision already returns the
response for the verdict Rust produced; this op renders a verdict the daemon
adjusted afterwards (a saved approval, a queued review, a policy repair). This
module only ships the adjusted verdict, binds the reply by ``request_id`` plus
``request_sha256`` and decodes it. A missing, malformed or mismatched reply
returns ``None``; nothing is ever rendered in Python.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import time
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, cast
from uuid import uuid4

from . import native_hook_availability as _native_hook_availability
from .mdm.runtime_request import runtime_answer
from .native_context import _canonical_request_sha256, _resolve_digest_home, ensure_resident_prerequisite
from .native_execution import _matches_variant, _resident_request
from .native_payload_facts import project_fact_inputs
from .native_store_policy import _payload

if TYPE_CHECKING:
    from .store_policy import PolicyLookupEvidence

_EXACT = _native_hook_availability.offline_availability()["pre_tool"]["exact"]
_TRANSPORT = _native_hook_availability.offline_availability()["resident_transport"]["render"]
HOOK_RENDER_FEATURE: str = _TRANSPORT["feature"]
_CONTAINMENT_CLI_FEATURE: str = _TRANSPORT["containment_feature"]
_REQUEST_SCHEMA = _TRANSPORT["request"]
_RESULT_SCHEMA = _TRANSPORT["result"]
_TIMEOUT_SECONDS = _TRANSPORT["timeout_ms"] / 1000
_FAIL_CLOSED_RENDER_TIMEOUT_SECONDS = _TRANSPORT["failure_timeout_ms"] / 1000
# Literal transport ceilings keep every offered size visible to the static
# frame audit. Reject a contract with an unrecognized size before dispatch.
_MAX_REQUEST_BYTES = 256 * 1024
_DAEMON_REPLY_MAX_REQUEST_BYTES = 4 * 1024 * 1024
_EXACT_COMMAND_BLOCK_MAX_REQUEST_BYTES = 6 * 1024 * 1024 - 64 * 1024
_CLI_HOOK_EMIT_MAX_REQUEST_BYTES = _TRANSPORT["limits"]["cli_hook_emit"]
_CURSOR_ROUTE_MAX_REQUEST_BYTES = _TRANSPORT["limits"]["cursor_shell_route"]
_LOGGER = logging.getLogger(__name__)
availability_harness_response = _native_hook_availability.availability_harness_response
canonical_hook_event_name = _native_hook_availability.canonical_hook_event_name
native_render_fail_closed_response = _native_hook_availability.native_render_fail_closed_response


def _render_payload(
    request: dict[str, object],
    guard_home: Path | None,
    deadline: float | None = None,
    *,
    max_request_bytes: int = _MAX_REQUEST_BYTES,
    timeout_seconds: float = _TIMEOUT_SECONDS,
) -> dict[str, object] | None:
    if deadline is not None:
        timeout_seconds = min(timeout_seconds, deadline - time.monotonic())
        if timeout_seconds <= 0:
            return None
    home = Path(_resolve_digest_home(guard_home))
    if not ensure_resident_prerequisite(home):
        return None
    wire: dict[str, object] = {"schema": _REQUEST_SCHEMA, "request_id": f"hook-render-{uuid4().hex}", **request}
    try:
        response = _resident_request(
            operation="hook_render",
            request=wire,
            guard_home=home,
            timeout_seconds=timeout_seconds,
            required_feature=HOOK_RENDER_FEATURE,
            response_schema=_RESULT_SCHEMA,
            max_request_bytes=max_request_bytes,
            record_success=False,
        )
    except (TypeError, ValueError, OSError, RuntimeError):
        return None
    return _payload(response, wire, home)


def _render(
    request: dict[str, object], guard_home: Path | None, deadline: float | None = None
) -> dict[str, object] | None:
    payload = _render_payload(request, guard_home, deadline)
    rendered = payload.get("response") if payload is not None else None
    return dict(rendered) if isinstance(rendered, dict) else None


def native_hook_availability(
    payload: Mapping[str, object], *, guard_home: Path | None = None, deadline: float | None = None
) -> dict[str, object] | None:
    """Read event outage posture from the Rust renderer."""

    rendered = _render_payload(
        {"kind": "availability", "harness": "hook", "cli": {"payload": dict(payload)}},
        guard_home,
        deadline,
    )
    response = rendered.get("response") if rendered is not None else None
    return dict(response) if isinstance(response, dict) else None


def native_unavailable_event_response(
    payload: Mapping[str, object],
    harness: str,
    *,
    guard_home: Path | None = None,
    deadline: float | None = None,
    record_post_tool_activity: bool = False,
    record_pre_tool_activity: bool = False,
    include_structured_outage: bool = False,
    workspace: Path | None = None,
    reason_code: str | None = None,
    reason: str | None = None,
    prompt_reason: str | None = None,
    failure_code: str | None = None,
    watch_continue: bool = False,
) -> dict[str, object] | None:
    """Ask Rust for the canonical event and its outage response.

    The resident owns event aliases, permission passthrough and post-tool
    evidence admission. Python only decodes this transport envelope.
    """

    params: dict[str, object] = {
        "payload": dict(payload),
        "record_post_tool_activity": record_post_tool_activity,
    }
    if record_pre_tool_activity:
        params["record_pre_tool_activity"] = True
    if include_structured_outage:
        params["include_structured_outage"] = True
        if workspace is not None and workspace.is_absolute():
            params["workspace"] = str(workspace)
    if reason_code is not None:
        params["reason_code"] = reason_code
    if reason is not None:
        params["reason"] = reason
    if prompt_reason is not None:
        params["prompt_reason"] = prompt_reason
    if failure_code is not None:
        params["failure_code"] = failure_code
    if watch_continue:
        params["watch_continue"] = True
    # A foreign pre-upgrade resident rejects the new kind before recording.
    # The installed standalone renderer can then apply the same failure code.
    rendered = native_render_cli(
        _TRANSPORT["unavailable"][int(failure_code is not None)],
        harness,
        params,
        guard_home=guard_home,
        deadline=deadline,
    )
    if rendered is None or rendered[0] != "document" or not isinstance(rendered[1], Mapping):
        return None
    document = rendered[1]
    event_name = document.get("event_name")
    response = document.get("response")
    if not isinstance(event_name, str) or not event_name or not isinstance(response, Mapping):
        return None
    result: dict[str, object] = {
        "event_name": event_name,
        "response": {str(key): value for key, value in response.items()},
        "activity_recorded": document.get("activity_recorded") is True,
    }
    if isinstance(pending := document.get("post_tool_activity_pending"), bool):
        result["post_tool_activity_pending"] = pending
    if document.get("watch_continue") is True:
        result["watch_continue"] = True
    if include_structured_outage:
        for key in ("structured_outage", "structured_outage_response"):
            if isinstance(outage := document.get(key), dict):
                result[key] = outage
    return result


def native_render_cli(
    kind: str,
    harness: str,
    params: Mapping[str, object],
    *,
    guard_home: Path | None = None,
    deadline: float | None = None,
) -> tuple[str, dict[str, object] | None] | tuple[str, dict[str, object] | None, str] | None:
    """Render the in-process CLI hook outcome; ``None`` when the resident cannot answer.

    ``kind`` is ``cli_response`` or ``cli_document``. The result is the outcome
    (``document``, ``silent`` or ``fallback``) and the document for ``document``.
    """

    wire: dict[str, object] = {"kind": kind, "harness": harness, "cli": dict(params)}
    limits = _TRANSPORT["limits"]
    size = limits.get(kind, limits["*"])
    probe = _TRANSPORT["probe"]
    timeout = _TIMEOUT_SECONDS
    if kind == probe["kind"] and params.get("op") == probe["op"] and probe["key"] in params:
        timeout = probe["timeout_ms"] / 1000
    elif kind in _TRANSPORT["failure_kinds"]:
        timeout = _FAIL_CLOSED_RENDER_TIMEOUT_SECONDS
    if size == _MAX_REQUEST_BYTES:
        payload = _render_payload(wire, guard_home, deadline, timeout_seconds=timeout)
    elif size == _DAEMON_REPLY_MAX_REQUEST_BYTES:
        payload = _render_payload(
            wire, guard_home, deadline, max_request_bytes=_DAEMON_REPLY_MAX_REQUEST_BYTES, timeout_seconds=timeout
        )
    elif size == _EXACT_COMMAND_BLOCK_MAX_REQUEST_BYTES:
        payload = _render_payload(
            wire,
            guard_home,
            deadline,
            max_request_bytes=_EXACT_COMMAND_BLOCK_MAX_REQUEST_BYTES,
            timeout_seconds=timeout,
        )
    else:
        return None
    outcome = payload.get("outcome") if payload is not None else None
    if payload is None or outcome not in _TRANSPORT["outcomes"]:
        return None
    document = payload.get("response")
    rendered = (str(outcome), dict(document) if isinstance(document, dict) else None)
    native_policy_status = payload.get("native_policy_status")
    if kind == _TRANSPORT["policy_status"] and isinstance(native_policy_status, str):
        return (*rendered, native_policy_status)
    return rendered


def native_posture_granted(
    purpose: str,
    source: Mapping[str, object] | None,
    harness: object,
    *,
    guard_home: Path | None = None,
    deadline: float | None = None,
) -> bool:
    """Accept only the exact document and boolean named by the native query."""
    plan = _native_hook_availability.offline_availability()["posture"][purpose]
    envelope = plan.get("envelope", harness)
    if not isinstance(envelope, str):
        return False
    argument = None
    if source is not None:
        argument = {key: source.get(key) for key in plan["fields"]} if "fields" in plan else dict(source)
    params: dict[str, object] = {plan["argument"]: argument}
    if "envelope" in plan:
        params["harness"] = harness
    reply = native_render_cli(plan["kind"], envelope, params, guard_home=guard_home, deadline=deadline)
    return (
        isinstance(reply, tuple)
        and len(reply) == 2
        and reply[0] == "document"
        and isinstance(reply[1], dict)
        and type(reply[1].get("value")) is bool
        and reply[1]["value"] is plan["grant"]
    )


def native_cli_hook_emit(
    harness: str,
    response: Mapping[str, object],
    *,
    event_name: str,
    guard_home: Path | None = None,
    deadline: float | None = None,
    bridge: bool = False,
    document: bool = False,
    deliver_failure: bool = False,
) -> dict[str, object] | None:
    """Transport a settled answer in the Rust-selected delivery mode."""
    from .mdm import runtime_request

    plan = _native_hook_availability.offline_availability()["cli_worker"]["emit"]
    mode = plan["modes"][int(bridge)][int(document)][int(deliver_failure)]
    params: dict[str, object] = {"event_name": event_name, **mode["params"]}
    if guard_home is not None:
        params["guard_home"] = str(guard_home)
    if "document" in params:
        with suppress(RuntimeError):
            params["home_dir"] = str(Path.home())
    try:
        encoded = json.dumps(dict(response), ensure_ascii=True, separators=(",", ":"))
    except (TypeError, ValueError, RecursionError):
        if not mode["marker"]:
            return None
        encoded = None
    if encoded is None or (mode["marker"] and len(encoded) > _CLI_HOOK_EMIT_MAX_REQUEST_BYTES):
        params["delivery_failed"] = True
    else:
        params["response_json"] = encoded
    rendered = native_render_cli("cli_hook_emit", harness, params, guard_home=guard_home, deadline=deadline)
    answer = rendered[1] if rendered is not None else None
    if not mode["upgrade"] or (answer is not None and "stderr" in answer):
        return answer

    until = time.monotonic() + plan["timeout_ms"] / 1000
    standalone = dict(params)
    request = {"harness": harness, "params": standalone}
    # Quoting the inner document can exceed the standalone wire budget.
    if mode["marker"] and len(json.dumps(request, ensure_ascii=True)) > _CLI_HOOK_EMIT_MAX_REQUEST_BYTES:
        standalone.pop("response_json", None)
        standalone["delivery_failed"] = True
    canonical = runtime_request.runtime_answer(
        plan["feature"],
        plan["command"],
        request,
        output_limit=plan["output_limit"],
        deadline=until if deadline is None else min(until, deadline),
        bounded_input=True,
        allow_bundled_helper=True,
        extra_features=tuple(plan["marker_features"]) if "delivery_failed" in standalone else (),
    )
    return answer if canonical is None else canonical


def native_cursor_shell_route(
    payload: Mapping[str, object],
    *,
    home_dir: Path,
    guard_home: Path,
    workspace: Path | None,
    binding: Callable[[], Mapping[str, object] | None],
    deadline: float | None,
) -> dict[str, object] | None:
    """Pass the hook and any requested workspace or launcher facts to Rust."""
    from .contained_sink_command import contained_sink_command_prefix
    from .native_hook_edge import _capture_deadline

    params: dict[str, object] = {
        "op": "answer",
        "payload": dict(payload),
        "workspace": str(workspace) if workspace is not None else None,
        "home_dir": str(home_dir),
        "guard_home": str(guard_home),
        "native_sink": True,
    }

    def query(until: float | None) -> dict[str, object] | None:
        try:
            rendered = native_render_cli("cursor_shell_route", "cursor", params, guard_home=guard_home, deadline=until)
        except Exception:
            _LOGGER.warning("Cursor shell route unavailable", exc_info=True)
            return None
        return rendered[1] if rendered is not None else None

    document = query(deadline)
    if document is None:
        return None
    value = document.get("value")
    needed = document.get("needs")
    try:
        if needed == "probe_binding":
            snapshot = binding()
            if snapshot is not None:
                deadline, budget = _capture_deadline(deadline)
                params["snapshot"] = {
                    key: snapshot.get(key) for key in ("generation", "policy_digest", "runtime_identity")
                }
                params["harness_postures"] = snapshot.get("harness_postures")
                params["probe_budget_ms"] = budget
        if (needed == "sink_command" or "snapshot" in params) and (deadline is None or time.monotonic() < deadline):
            params["sink_command"] = list(contained_sink_command_prefix())
            answered = query(deadline)
            if answered is not None and isinstance(answered.get("value"), dict):
                value = answered["value"]
    except Exception:
        _LOGGER.warning("Cursor shell route inputs unavailable", exc_info=True)
    return dict(value) if isinstance(value, dict) else None


@dataclass(frozen=True, slots=True)
class NativeExactCommandBlockResult:
    response: dict[str, object] | None
    facts_available: bool
    command_available: bool
    failure_code: str | None = None


def native_exact_command_block_response(
    store: object,
    *,
    harness: str,
    command: str | None,
    native_result: Mapping[str, object],
    workspace: Path | None,
    edge_hint: object = None,
    deadline: float | None = None,
) -> dict[str, object] | None:
    if not _EXACT["command"][int(command is not None)][int(edge_hint is False)]:
        return None
    selector = {**_EXACT["request"], "command": command, "edge_hint": edge_hint}
    result = _saved_approval_response(store, harness, native_result, workspace, deadline, selector)
    return result if isinstance(result, dict) else None


def native_allowed_exact_command_block_response(
    store: object,
    *,
    harness: str,
    payload: Mapping[str, object],
    native_result: Mapping[str, object],
    workspace: Path | None,
    edge_hint: object = None,
    deadline: float | None = None,
) -> NativeExactCommandBlockResult:
    selector = {**_EXACT["request"], "payload": project_fact_inputs(payload, harness=harness), "edge_hint": edge_hint}
    result = _saved_approval_response(
        store, harness, native_result, workspace, deadline, selector, render_kind=_EXACT["kind"]
    )
    if isinstance(result, NativeExactCommandBlockResult):
        return result
    return NativeExactCommandBlockResult(None, False, False, _EXACT["missing"])


def native_saved_decision_response(
    store: object,
    *,
    harness: str,
    token: str | None,
    artifact_id: str,
    native_result: Mapping[str, object],
    workspace: Path | None,
    deadline: float | None = None,
    payload: Mapping[str, object] | None = None,
    home_dir: Path | None = None,
) -> dict[str, object] | None:
    if token is None:
        return None
    selector: dict[str, object] = {"check": "action", "artifact_id": artifact_id, "token": token}
    if payload is not None and native_result.get("reason_code") == _TRANSPORT["site_review"]:
        # The resident derives a site grant's selectors from the hook itself (BP-T065), reading
        # the launch from the hook's home when no lane binds one.
        selector.update(payload=dict(payload), review=dict(native_result))
        if home_dir is not None:
            selector["home_dir"] = str(home_dir)
    answer = _saved_approval_response(store, harness, native_result, workspace, deadline, selector)
    return answer if isinstance(answer, dict) else None


def _saved_approval_response(
    store: object,
    harness: str,
    native_result: Mapping[str, object],
    workspace: Path | None,
    deadline: float | None,
    selector: dict[str, object],
    *,
    render_kind: str = "saved_approval",
) -> dict[str, object] | NativeExactCommandBlockResult | None:
    from .hook_review.hook_fail_closed import fail_closed_pre_tool

    home = getattr(store, "guard_home", None)
    procure = getattr(store, "policy_lookup_evidence", None)
    if not isinstance(home, Path) or not callable(procure):
        return None
    action = native_result.get("action")
    inputs: dict[str, object] = {
        **selector,
        "guard_home": str(home),
        "workspace": str(workspace) if workspace is not None else None,
        # The preflight only reads the action type. Carry the full verdict
        # when Rust has a saved decision to evaluate or render.
        "verdict": {"action": {"action_type": action.get("action_type")}} if isinstance(action, Mapping) else {},
    }

    def request() -> dict[str, object] | None:
        rendered = native_render_cli(render_kind, harness, inputs, guard_home=home, deadline=deadline)
        return rendered[1] if rendered is not None else None

    first = answer = request()
    exact = render_kind == _EXACT["kind"]
    if exact and first is None:
        return None
    lookup = answer is not None and answer.get("needs_lookup") is True
    if (
        exact
        and lookup
        and first is not None
        and not _matches_variant(first, _EXACT["lookup"], optional=_EXACT["optional"], extensible=True)
    ):
        return None
    if lookup:
        inputs["verdict"] = dict(native_result)
        try:
            evidence = cast("PolicyLookupEvidence", procure())
        except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error) as error:
            _LOGGER.warning("Native saved decision evidence unavailable (%s)", type(error).__name__)
            inputs["evidence"] = None
        else:
            inputs["evidence"] = {
                "degraded": evidence.degraded_trust_status is not None,
                "now": evidence.now,
                "integrity_state": evidence.integrity_state,
                "integrity_key_b64": evidence.integrity_key_b64,
                "integrity_key_id": evidence.integrity_key_id,
                "local_once_integrity_key_b64": evidence.local_once_integrity_key_b64,
                "local_once_integrity_key_id": evidence.local_once_integrity_key_id,
            }
        answer = request()
    if exact and first is not None:
        if answer is not None and _matches_variant(answer, _EXACT["fields"], extensible=True):
            facts = answer["facts_available"] is True
            command = answer["command_available"] is True
            value = cast("dict[str, object] | None", answer["value"])
            required = _EXACT["required"][int(selector.get("edge_hint") is True)][int(lookup)]
            routes = _EXACT["terminal"][int(required)][int(facts)][int(command)]
            route = routes[int(value is not None)]
            expired = deadline is not None and time.monotonic() >= deadline
            if _EXACT["accept"][int("completion" in answer)][int(expired)] and answer.get("completion", route) == route:
                if route in _EXACT["completed"]:
                    return NativeExactCommandBlockResult(value, facts, command)
                return NativeExactCommandBlockResult(None, facts, command, route)
        fallback = fail_closed_pre_tool(harness, guard_home=home, deadline=deadline)
        return NativeExactCommandBlockResult(
            fallback, first.get("facts_available") is True, first.get("command_available") is True
        )
    if answer is None:
        return fail_closed_pre_tool(harness, guard_home=home, deadline=deadline)
    value = answer.get("value")
    return dict(value) if isinstance(value, dict) else None


def native_render_containment_review(
    harness: str, verdict: Mapping[str, object], *, guard_home: Path, deadline: float | None
) -> dict[str, object] | None:
    request: dict[str, object] = {"kind": "containment_review", "harness": harness, "verdict": dict(verdict)}
    rendered = _render(request, guard_home, deadline)
    if rendered is not None:
        return rendered
    # This projection touches no policy or approval state and can run from
    # the verified wheel while an earlier resident remains selected.
    wire = {"schema": _REQUEST_SCHEMA, "request_id": f"hook-render-{uuid4().hex}", **request}
    local_deadline = time.monotonic() + _FAIL_CLOSED_RENDER_TIMEOUT_SECONDS
    answer = runtime_answer(
        _CONTAINMENT_CLI_FEATURE,
        _TRANSPORT["containment_command"],
        wire,
        deadline=local_deadline if deadline is None else min(deadline, local_deadline),
        output_limit=_MAX_REQUEST_BYTES,
        bounded_input=True,
        allow_bundled_helper=True,
    )
    if (
        answer is None
        or answer.get("schema") != _RESULT_SCHEMA
        or answer.get("request_id") != wire["request_id"]
        or answer.get("request_sha256") != "sha256:" + _canonical_request_sha256(wire)
        or answer.get("status") != "ok"
        or answer.get("code") != "ok"
    ):
        return None
    payload = answer.get("payload")
    response = payload.get("response") if isinstance(payload, dict) else None
    return dict(response) if isinstance(response, dict) else None


def native_render_recording_only_pre_tool(
    harness: str, *, reason_code: str, reason: str, guard_home: Path | None = None, deadline: float | None = None
) -> dict[str, object] | None:
    """Render a Watch-posture PreToolUse that continues instead of pausing."""

    return _render(
        {"kind": "recording_only_pre_tool", "harness": harness, "reason_code": reason_code, "reason": reason},
        guard_home,
        deadline,
    )


def native_render_fail_closed_verdict(
    harness: str,
    verdict: Mapping[str, object],
    *,
    approval_url: str | None = None,
    guard_home: Path | None = None,
    deadline: float | None = None,
) -> dict[str, object] | None:
    """Render the fixed deny for a verdict whose native response was missed."""

    params: dict[str, object] = {"verdict": dict(verdict)}
    if approval_url:
        params["approval_url"] = approval_url
    kind = _TRANSPORT["verdict"][int(bool(approval_url))]
    rendered = native_render_cli(kind, harness, params, guard_home=guard_home, deadline=deadline)
    if rendered is None or rendered[0] != "document":
        return None
    return rendered[1]


__all__ = [
    "HOOK_RENDER_FEATURE",
    "NativeExactCommandBlockResult",
    "native_allowed_exact_command_block_response",
    "native_cli_hook_emit",
    "native_exact_command_block_response",
    "native_hook_availability",
    "native_posture_granted",
    "native_render_cli",
    "native_render_fail_closed_response",
    "native_render_fail_closed_verdict",
    "native_render_recording_only_pre_tool",
]
