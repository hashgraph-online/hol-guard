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
import time
from collections.abc import Callable, Mapping
from contextlib import suppress
from pathlib import Path
from typing import Any
from uuid import uuid4

from . import native_hook_availability as _native_hook_availability
from .native_context import _resolve_digest_home, ensure_resident_prerequisite
from .native_execution import _resident_request
from .native_saved_decision import (
    NativeExactCommandBlockResult as NativeExactCommandBlockResult,
)
from .native_saved_decision import (
    native_allowed_exact_command_block_response as native_allowed_exact_command_block_response,
)
from .native_saved_decision import (
    native_exact_command_block_response as native_exact_command_block_response,
)
from .native_saved_decision import (
    native_saved_decision_response as native_saved_decision_response,
)
from .native_store_policy import _payload

_TRANSPORT = _native_hook_availability.offline_availability()["resident_transport"]["render"]
HOOK_RENDER_FEATURE: str = _TRANSPORT["feature"]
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

    params = _native_hook_availability.outage_request(
        payload,
        record_post_tool_activity or record_pre_tool_activity,
        watch_continue,
        reason_code=reason_code,
        reason=reason,
        prompt_reason=prompt_reason,
        failure_code=failure_code,
    )
    params["record_post_tool_activity"] = record_post_tool_activity
    if record_pre_tool_activity:
        params["record_pre_tool_activity"] = True
    if include_structured_outage:
        params["include_structured_outage"] = True
        if workspace is not None and workspace.is_absolute():
            params["workspace"] = str(workspace)
    # A foreign pre-upgrade resident rejects the new kind before recording.
    # The installed standalone renderer can then apply the same failure code.
    rendered = native_render_cli(
        _TRANSPORT["unavailable"][int(failure_code is not None)],
        harness,
        params,
        guard_home=guard_home,
        deadline=deadline,
    )
    # The Rust reply route distinguishes a missing stamp from a malformed one.
    # Keep event identity even when the renderer omitted the response.
    return rendered[1] if rendered is not None and rendered[0] == "document" else None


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
    # The installed Rust command renders a settled CLI decision without
    # another resident round trip. Keep older renderers as a read-only fallback.
    if mode["upgrade"]:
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
        if canonical is not None:
            return canonical
    rendered = native_render_cli("cli_hook_emit", harness, params, guard_home=guard_home, deadline=deadline)
    return rendered[1] if rendered is not None else None


def native_early_response(
    call: str,
    harness: str,
    payload: dict[str, object],
    *,
    home_dir: Path,
    guard_home: Path,
    workspace: Path | None,
    binding: Callable[[], Mapping[str, object] | None],
    deadline: float | None,
) -> dict[str, object] | None:
    """Relay a lifecycle transaction or shell probe on one worker channel."""
    from .native_caller import contained_sink_command_prefix
    from .native_hook_direct import _DRIVER, native_hook_direct
    from .native_hook_edge import _capture_deadline
    from .native_stdio import NestedExchange, driver_exchange

    def direct(step: dict[str, Any], nested: NestedExchange) -> dict[str, object]:
        value = native_hook_direct(
            harness=harness,
            guard_home=guard_home,
            payload=payload,
            workspace=workspace,
            home_dir=home_dir,
            deadline=deadline,
            lifecycle_only=step["lifecycle_only"],
            nested=nested,
        )
        return {"ok": True, "value": value}

    def respond(step: dict[str, Any]) -> dict[str, object]:
        nonlocal deadline
        try:
            if deadline is not None and time.monotonic() >= deadline:
                return {"ok": True}
            if step["op"] == "binding":
                snapshot = binding()
                if snapshot is None:
                    return {"ok": True}
                deadline, _ = _capture_deadline(deadline)
                return {
                    "ok": True,
                    "snapshot": {k: snapshot.get(k) for k in step["keys"]},
                    "harness_postures": snapshot.get("harness_postures"),
                }
            if step["op"] == "launcher":
                argv = contained_sink_command_prefix(deadline=deadline)
                return {
                    "ok": True,
                    "command": list(argv),
                    "remaining_ms": None if deadline is None else int((deadline - time.monotonic()) * 1000),
                }
            params = dict(
                step["params"],
                payload=payload,
                workspace=str(workspace) if workspace is not None else None,
                home_dir=str(home_dir),
                guard_home=str(guard_home),
            )
            rendered = native_render_cli(
                step["kind"], step["harness"], params, guard_home=guard_home, deadline=deadline
            )
            return {"ok": True, "value": rendered[1] if rendered else None}
        except Exception:
            _LOGGER.warning("Shell route inputs unavailable", exc_info=True)
            return {"ok": True}

    # A finished probe may still have a fallback to deliver when the
    # last resident call times out. No callback gets this delivery margin.
    limit = time.monotonic() + 60 if deadline is None else deadline + 0.1
    result = driver_exchange(_DRIVER, limit, {"early": call}, respond, nested_responder=direct)
    response = result.get("response") if result else None
    return response if isinstance(response, dict) else None


def native_render_recording_only_pre_tool(
    harness: str, *, reason_code: str, reason: str, guard_home: Path | None = None, deadline: float | None = None
) -> dict[str, object] | None:
    """Render a Watch-posture PreToolUse that continues instead of pausing."""

    return _render(
        {"kind": "recording_only_pre_tool", "harness": harness, "reason_code": reason_code, "reason": reason},
        guard_home,
        deadline,
    )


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
    "native_render_recording_only_pre_tool",
]
