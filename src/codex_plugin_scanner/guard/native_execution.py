"""Resident bridge for contained-execution, MCP-probe and prompt ops (RTM-020).

Package-shim administration lives in ``native_shim_admin``.

Each helper sends a native request and decodes its response. A missing or
malformed response returns ``None``; enforcement callers must treat that as
unavailable authority, not permission to substitute Python decisions.
"""

from __future__ import annotations

import json
import math
import os
import threading
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast, get_args

from .models import GuardAction
from .native_hook_direct_contract import is_valid_direct_result
from .native_resident_client import native_resident_client_request, record_native_resident_error_frame
from .native_runtime import NativeRuntimeStatus, _isolated_environment, native_runtime_status
from .native_runtime_resilience import (
    native_record_resident_failure,
    native_record_resident_success,
)

if TYPE_CHECKING:
    from .contained_runner_result import ContainedRunnerResult
    from .contained_workspace_write_execution import ContainedWorkspaceWriteResult
    from .runtime.effect_decision import DecisionReason, EffectDecision, PositiveProof

_MAX_REQUEST_BYTES = 256 * 1024
_RESIDENT_PROTOCOL_FEATURE = "resident-protocol-v2"
_CONTAINED_EXECUTION_FEATURE = "contained-execution-v1"
_MCP_STDIO_PROBE_FEATURE = "mcp-stdio-probe-v1"
_MCP_STDIO_SESSION_FEATURE = "mcp-stdio-session-v1"
_MCP_STDIO_SESSION_OPEN_SCHEMA = "guard-mcp-stdio-session-open-request.v1"
_MCP_STDIO_SESSION_IO_SCHEMA = "guard-mcp-stdio-session-io-request.v1"
_MCP_STDIO_SESSION_RESULT_SCHEMA = "guard-mcp-stdio-session-result.v1"
# Result envelopes that carry more than ``schema`` and ``result``.
_RESULT_KEYS = {
    "contained_node_execute": frozenset({"schema", "result", "refusal"}),
    "hook_protection_admission": frozenset({"schema", "request_id", "result"}),
    # Secret execution deliberately returns only child status and redacted
    # metadata. The secret value never crosses this bridge.
    "secret_execute": frozenset({"ok", "schema", "status", "redacted", "binding_digest"}),
}


def _valid_secret_execute_result(decoded: dict[str, object]) -> bool:
    status = decoded.get("status")
    binding_digest = decoded.get("binding_digest")
    return (
        decoded.get("ok") is True
        and type(decoded.get("redacted")) is bool
        and (status is None or type(status) is int)
        and isinstance(binding_digest, str)
        and len(binding_digest) == 64
        and all(character in "0123456789abcdef" for character in binding_digest)
    )


# Terminal/vocab statuses each session op may legitimately return. A reported
# "error"/"exited"/"eof" is a terminal native answer — the caller must see it
# rather than get None and silently fall back to a Python subprocess.
_MCP_SESSION_ACCEPTED_STATUS = {
    "mcp_stdio_session_open": frozenset({"opened", "exited", "error"}),
    "mcp_stdio_session_send": frozenset({"sent", "error"}),
    "mcp_stdio_session_recv": frozenset({"event", "running", "timeout", "eof", "exited", "error"}),
    "mcp_stdio_session_close": frozenset({"closed", "error"}),
    "mcp_stdio_session_cancel": frozenset({"cancelled", "error"}),
}
_PROMPT_ANALYZE_FEATURE = "prompt-analyze-v2"


def _request_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


def _resident_request(
    *,
    operation: str,
    request: dict[str, object],
    guard_home: Path,
    timeout_seconds: float,
    required_feature: str,
    response_schema: str | None = None,
    max_request_bytes: int = _MAX_REQUEST_BYTES,
    record_success: bool = True,
    record_resilience: bool = True,
    status: NativeRuntimeStatus | None = None,
    diagnostic: bool = False,
    idle_only: bool = False,
    deadline_monotonic: float | None = None,
    on_send: Callable[[], None] | None = None,
    on_response: Callable[[], None] | None = None,
) -> dict[str, object] | None:
    """Envelope + transport shared by all contained-execution ops.

    ``on_response`` marks a received frame before validation without exposing
    response bytes; it is not called when the transport returns no frame.

    ``status`` is the caller's already-resolved runtime status; resolving it is
    a stat-heavy walk that a caller recording resident health needs too, so it
    is passed along instead of being resolved twice per request.

    Pass ``record_success=False`` when the caller validates the reply further
    and records success itself; otherwise a resident that keeps sending
    unusable replies would reset the failure streak on every call. With
    ``record_success=False`` every resident-originated ``None`` (transport,
    malformed or non-object body, wrong schema, unaccepted status) records its
    own failure here, so the caller must not record those again.
    """
    if status is None:
        status = native_runtime_status()
    if not status.available or not status.compatible or status.identity is None or status.capabilities is None:
        return None
    features = set(status.capabilities.features)
    if _RESIDENT_PROTOCOL_FEATURE not in features or required_feature not in features:
        return None

    envelope = {
        "operation": operation,
        "request": request,
        "deadline_budget_ms": max(1, int(timeout_seconds * 1000)),
    }
    restart_deadline = (
        deadline_monotonic
        if operation in {"hook_adapter", "codex_live_input"} and "hook-adapter-restart-wait-v1" in features
        else None
    )
    if restart_deadline is not None:
        now_micros = time.time_ns() // 1_000
        remaining = max(0.0, restart_deadline - time.monotonic())
        envelope["deadline_at_unix_micros"] = now_micros + int(remaining * 1_000_000)
    try:
        payload = json.dumps(envelope).encode("utf-8")
    except (TypeError, ValueError):
        return None
    if len(payload) > max_request_bytes:
        return None
    environment = _isolated_environment()
    send = native_resident_client_request
    if restart_deadline is not None:
        send = partial(send, deadline_monotonic=restart_deadline, native_restart_wait=True)
    elif operation == "hook_review_pause" and deadline_monotonic is not None:
        send = partial(send, deadline_monotonic=deadline_monotonic)
    if idle_only:
        send = partial(send, idle_only=True, deadline_monotonic=deadline_monotonic)
    if on_send is not None:
        on_send()
    response = send(
        executable=status.identity.path,
        guard_home=guard_home,
        environment=environment,
        payload=payload,
        timeout_seconds=timeout_seconds,
        diagnostic=diagnostic,
    )
    if response is None:
        if record_resilience:
            native_record_resident_failure(status.identity.sha256, guard_home, reason=f"native_{operation}_transport")
        return None
    if on_response is not None:
        on_response()
    try:
        decoded = json.loads(response.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        if record_resilience:
            native_record_resident_failure(status.identity.sha256, guard_home, reason=f"native_{operation}_malformed")
        return None
    if not isinstance(decoded, dict):
        if record_resilience and not record_success:
            native_record_resident_failure(status.identity.sha256, guard_home, reason=f"native_{operation}_malformed")
        return None
    if "schema" not in decoded and not diagnostic:
        record_native_resident_error_frame(decoded)
    if response_schema is not None and decoded.get("schema") != response_schema:
        if record_resilience:
            native_record_resident_failure(status.identity.sha256, guard_home, reason=f"native_{operation}_schema")
        return None
    result_schema = {
        "prompt_analyze": "guard-prompt-analyze-result.v1",
        "mcp_stdio_probe": "guard-mcp-stdio-probe-result.v1",
        "contained_node_execute": "guard-contained-node-execute-result.v2",
        "contained_typescript_execute": "guard-contained-typescript-execute-result.v1",
        "contained_package_script_execute": "guard-contained-package-script-execute-result.v1",
        "contained_workspace_write_execute": "guard-contained-workspace-write-execute-result.v1",
        "containment_health_probe": "guard-containment-health-probe-result.v1",
        "contained_execute": "guard-contained-execute-result.v1",
        "hook_payload_facts": "guard-hook-payload-facts-result.v1",
        "hook_connector_facts": "guard-hook-connector-facts-result.v1",
        "hook_policy_fence_window": "guard-hook-policy-fence-window-result.v1",
        "hook_policy_admission": "guard-hook-policy-admission-result.v1",
        "hook_protection_admission": "guard-hook-protection-admission-result.v1",
        "hook_review_binding": "guard-hook-review-binding-result.v1",
        "hook_review_pause": "guard-hook-review-pause-result.v1",
        "hook_review_pause_effect": "guard-hook-review-pause-effect-result.v1",
        "secret_execute": "guard.secret-exec-result.v1",
    }.get(operation)
    if operation == "hook_direct":
        if not is_valid_direct_result(decoded):
            if record_resilience:
                native_record_resident_failure(status.identity.sha256, guard_home, reason="native_hook_direct_schema")
            return None
    elif operation == "cloud_catalog":
        # Producer/completion replies use a strict payload/error union, with
        # no status field. Keep native validation refusals intact.
        if decoded.get("schema") != "guard-cloud-catalog-result.v2":
            return None
        if set(decoded) == {"schema", "payload"}:
            if not isinstance(decoded["payload"], dict):
                return None
        elif set(decoded) == {"schema", "error"}:
            if not isinstance(decoded["error"], str) or decoded["error"] not in {
                "catalog_invalid",
                "catalog_limit",
                "catalog_unavailable",
            }:
                return None
        else:
            return None
    elif result_schema is not None:
        # These versioned Rust replies have no status field. Do not discard
        # valid native results or reinterpret them through a Python fallback.
        result_keys = _RESULT_KEYS.get(operation, frozenset({"schema", "result"}))
        if decoded.get("schema") != result_schema or set(decoded) != result_keys:
            return None
        if operation == "secret_execute" and not _valid_secret_execute_result(decoded):
            if record_resilience:
                native_record_resident_failure(
                    status.identity.sha256,
                    guard_home,
                    reason="native_secret_execute_value",
                )
            return None
    else:
        # Session/terminal ops report success under their own status, not
        # "ok". Requiring "ok" dropped every successful mcp_stdio_session_open
        # ("opened") / recv ("event") / close ("closed") and forced a silent
        # Python fallback the resident should own.
        accepted = _MCP_SESSION_ACCEPTED_STATUS.get(operation)
        if operation in {
            "mcp_proxy_decide",
            "policy_decision_lookup",
            "local_cli_grant_decide",
            "local_cli_hook",
            "connector_setup_context",
            "guard_store",
            "hook_evidence_writer",
            "hook_post_tool_single_evidence",
            "hook_post_tool_evidence",
            "hook_post_tool_resume",
            "local_mcp_grant_decide",
            "contributed_mcp_decide",
            "approval_proof_decide",
            "hook_decide",
            "hook_adapter",
            "codex_live_input",
            "request_context_build",
            "claim_approval_reuse_decisions",
            "approval_reuse_diagnostic",
            "approval_resolution_plan",
            "approval_queue_identity",
            "approval_bulk_eligibility",
            "codex_request_resume",
            "daemon_route",
            "context_assistance",
            "swarm",
            "context_agent",
            "daemon_handler",
            "extension_control",
            "extension_allow_hint",
            "approval_extension_recommendation",
            "hook_authority_state",
            "extension_control_authority",
            "hook_render",
            "protect_request",
            "protect_advisory_merge",
            "hook_artifact_compose",
            "consumer_artifact_compose",
            "mcp_tool_call_identity",
            "package_context_build",
            "policy_document_decide",
            "command_policy_decide",
            "command_expression_validate",
            "reviewed_invocation_bindings_validate",
            "tool_action_request_identity",
            "verified_read_execute",
            "adapter_state_integrity",
            "local_cli_reallow",
        }:
            accepted = frozenset({"ok", "error"})
        elif operation == "mcp_tool_policy_decide":
            accepted = frozenset({"ok", "need", "error"})
        elif operation == "native_bash_prepare":
            accepted = frozenset({"ok", "error", "denied", "unavailable"})
        accepted_statuses = accepted if accepted is not None else frozenset({"ok"})
        if decoded.get("status") not in accepted_statuses:
            if record_resilience and not record_success:
                native_record_resident_failure(status.identity.sha256, guard_home, reason=f"native_{operation}_status")
            return None
    if record_resilience and record_success:
        native_record_resident_success(status.identity.sha256, guard_home)
    return decoded


# ---------------------------------------------------------------------------
# Contained execution ops
# ---------------------------------------------------------------------------


class ContainedVerdictUnavailableError(RuntimeError):
    """The resident gave no usable verdict for a contained launch.

    Raised only for a caller that asked for it: a transport failure, a missing
    feature, a schema mismatch or an undecodable reply, as distinct from a
    well-formed reply that returns the launch to review.
    """


def _contained_request(
    *,
    op_prefix: str,
    request_schema: str,
    workspace: Path,
    manager: str,
    argv: Sequence[str],
    guard_home: Path,
    extra_fields: dict[str, object] | None = None,
    timeout_seconds: float = 10.0,
    require_verdict: bool = False,
) -> dict[str, object] | None:
    request: dict[str, object] = {
        "schema": request_schema,
        "request_id": _request_id(op_prefix),
        "workspace": str(workspace),
        "manager": manager,
        "argv": list(argv),
        "guard_home": str(guard_home),
    }
    if extra_fields:
        request.update(extra_fields)
    decoded = _resident_request(
        operation=op_prefix,
        request=request,
        guard_home=guard_home,
        timeout_seconds=timeout_seconds,
        required_feature=_CONTAINED_EXECUTION_FEATURE,
    )
    if decoded is None:
        if require_verdict:
            raise ContainedVerdictUnavailableError("resident_unavailable")
        return None
    refusal = decoded.get("refusal")
    if isinstance(refusal, str) and refusal:
        # The resident decided this launch must stop rather than return to
        # review, where it would otherwise run uncontained.
        raise SystemExit(refusal)
    result = decoded.get("result")
    if isinstance(result, dict):
        return result
    if require_verdict and result is not None:
        raise ContainedVerdictUnavailableError("result_invalid")
    return None


_CONTAINED_RUNNER_MAX_SECONDS = 600.0
# The resident spends time outside the contained process: a pre-run health
# probe (up to 5 s plus a 5 s kill wait), hashing and copying the workspace
# snapshot (5 s discovery budget plus copy time) and up to 5 s reaping a
# timed-out process. The slack must cover all of it so the resident, not the
# client, reports a timeout and a finished run is never discarded.
_CONTAINED_RUNNER_TRANSPORT_SLACK_SECONDS = 60.0


def _contained_runner_request(
    *,
    op_prefix: str,
    request_schema: str,
    workspace: Path,
    manager: str,
    argv: Sequence[str],
    guard_home: Path,
    shim_directory: Path,
    environment: Mapping[str, str],
    timeout_seconds: float,
    require_verdict: bool = False,
) -> dict[str, object] | None:
    """Send one contained local-runner request.

    ``timeout_seconds`` is the contained process timeout. The transport budget
    adds slack so the resident, not the client, reports a process timeout, and
    the resident's per-operation ceiling is raised to match.
    """

    process_timeout = min(max(float(timeout_seconds), 0.1), _CONTAINED_RUNNER_MAX_SECONDS)
    extra_fields: dict[str, object] = {
        "shim_directory": str(shim_directory),
        "environment": dict(environment),
        "timeout_seconds": process_timeout,
    }
    return _contained_request(
        op_prefix=op_prefix,
        request_schema=request_schema,
        workspace=workspace,
        manager=manager,
        argv=argv,
        guard_home=guard_home,
        extra_fields=extra_fields,
        timeout_seconds=process_timeout + _CONTAINED_RUNNER_TRANSPORT_SLACK_SECONDS,
        require_verdict=require_verdict,
    )


# runner -> (resident operation, request schema). The node and TypeScript
# requests carry only the shim's manager and argv; the resident parses the
# launch intent itself.
_RUNNER_OPERATIONS = {
    "node": ("contained_node_execute", "guard-contained-node-execute-request.v2"),
    "typescript": ("contained_typescript_execute", "guard-contained-typescript-execute-request.v2"),
    "package_script": ("contained_package_script_execute", "guard-contained-package-script-execute-request.v1"),
}


def contained_runner_execute_native(
    runner: str,
    workspace: Path,
    manager: str,
    argv: Sequence[str],
    *,
    guard_home: Path,
    shim_directory: Path,
    environment: Mapping[str, str],
    timeout_seconds: float = 120.0,
    require_verdict: bool = False,
) -> ContainedRunnerResult | None:
    """Run one exact local runner in the resident and decode its typed result.

    A node launch the resident refuses outright raises ``SystemExit`` with
    the resident's reason instead of returning to review. With
    ``require_verdict``, a reply that carries no usable verdict raises
    ``ContainedVerdictUnavailableError`` instead of returning ``None``.
    """

    operation, request_schema = _RUNNER_OPERATIONS[runner]
    result = _contained_runner_request(
        op_prefix=operation,
        request_schema=request_schema,
        workspace=workspace,
        manager=manager,
        argv=argv,
        guard_home=guard_home,
        shim_directory=shim_directory,
        environment=environment,
        timeout_seconds=timeout_seconds,
        require_verdict=require_verdict,
    )
    if result is None:
        return None
    try:
        return _contained_runner_result(result)
    except (KeyError, TypeError, ValueError):
        if require_verdict:
            raise ContainedVerdictUnavailableError("result_invalid") from None
        return None


contained_node_execute_native = partial(contained_runner_execute_native, "node")
contained_typescript_execute_native = partial(contained_runner_execute_native, "typescript")
contained_package_script_execute_native = partial(contained_runner_execute_native, "package_script")


def contained_workspace_write_execute_native(
    workspace: Path,
    command_text: str = "",
    *,
    guard_home: Path,
    timeout_seconds: float = 10.0,
    operation: str | None = None,
    source: str | None = None,
    target: str | None = None,
    environment: Mapping[str, str] | None = None,
) -> ContainedWorkspaceWriteResult | None:
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        return None
    request: dict[str, object] = {
        "schema": "guard-contained-workspace-write-execute-request.v1",
        "request_id": _request_id("contained_workspace_write_execute"),
        "workspace": str(workspace),
        "command_text": command_text,
        "operation": operation,
        "source": source,
        "target": target,
        "environment": dict(environment) if environment else None,
        "timeout_seconds": max(1, math.ceil(timeout_seconds)),
        "guard_home": str(guard_home),
    }
    decoded = _resident_request(
        operation="contained_workspace_write_execute",
        request=request,
        guard_home=guard_home,
        # The request above already hands the write its full execution budget.
        # Waiting for exactly that long leaves nothing for the resident to spawn
        # the process, drain its output and frame a reply, so a write that uses
        # its whole budget would come back as a transport failure and count
        # toward the shared native-runtime circuit. The contained runners add
        # the same slack for the same reason.
        timeout_seconds=timeout_seconds + _CONTAINED_RUNNER_TRANSPORT_SLACK_SECONDS,
        required_feature=_CONTAINED_EXECUTION_FEATURE,
    )
    if decoded is None:
        return None
    result = decoded.get("result")
    if not isinstance(result, dict):
        return None
    try:
        return _contained_workspace_write_result(result)
    except (KeyError, TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Containment health probe op
# ---------------------------------------------------------------------------

# The resident runs a real contained process under a five second timeout and
# may spend another five seconds reaping it, on top of resident start-up and
# sandbox setup. This matches the resident's own ceiling for the operation
# (CONTAINMENT_HEALTH_PROBE_TIMEOUT_CEILING_MS), which clamps anything larger.
_CONTAINMENT_HEALTH_PROBE_SECONDS = 15.0


def containment_health_probe_native(
    *,
    daemon_fingerprint: str,
    guard_home: Path,
) -> dict[str, object] | None:
    """Ask the resident for current containment health evidence."""

    request: dict[str, object] = {
        "schema": "guard-containment-health-probe-request.v1",
        "request_id": _request_id("containment_health_probe"),
        "daemon_fingerprint": daemon_fingerprint,
        "guard_home": str(guard_home),
    }
    decoded = _resident_request(
        operation="containment_health_probe",
        request=request,
        guard_home=guard_home,
        timeout_seconds=_CONTAINMENT_HEALTH_PROBE_SECONDS,
        required_feature=_CONTAINED_EXECUTION_FEATURE,
    )
    if decoded is None:
        return None
    result = decoded.get("result")
    return result if isinstance(result, dict) else None


# ---------------------------------------------------------------------------
# MCP stdio probe op
# ---------------------------------------------------------------------------


def mcp_stdio_probe_native(
    command_text: str,
    *,
    cwd: Path,
    home_dir: Path | None = None,
    extra_env: Mapping[str, str] | None = None,
    timeout_seconds: float = 6.0,
    connection_identity_hash: str | None = None,
    guard_home: Path,
    cancel: threading.Event | None = None,
) -> dict[str, object] | None:
    request: dict[str, object] = {
        "schema": "guard-mcp-stdio-probe-request.v1",
        "request_id": _request_id("mcp_stdio_probe"),
        "command_text": command_text,
        "cwd": str(cwd),
        "home_dir": str(home_dir) if home_dir else None,
        "extra_env": dict(extra_env) if extra_env else None,
        "timeout_seconds": timeout_seconds,
        "connection_identity_hash": connection_identity_hash,
        "guard_home": str(guard_home),
    }
    done = threading.Event()
    watcher: threading.Thread | None = None
    if cancel is not None:

        def deliver_cancellation() -> None:
            while not done.is_set():
                if not cancel.wait(0.05):
                    continue
                response = _resident_request(
                    operation="mcp_stdio_cancel",
                    request={"request_id": request["request_id"]},
                    guard_home=guard_home,
                    timeout_seconds=1.0,
                    required_feature=_MCP_STDIO_PROBE_FEATURE,
                )
                if response is None or response.get("cancelled") is True:
                    return
                if done.wait(0.05):
                    return

        watcher = threading.Thread(target=deliver_cancellation, daemon=True)
        watcher.start()
    try:
        decoded = _resident_request(
            operation="mcp_stdio_probe",
            request=request,
            guard_home=guard_home,
            timeout_seconds=timeout_seconds + 2.0,
            required_feature=_MCP_STDIO_PROBE_FEATURE,
            response_schema="guard-mcp-stdio-probe-result.v1",
        )
    finally:
        done.set()
        if watcher is not None:
            watcher.join(1.1)
    if decoded is None:
        return None
    result = decoded.get("result")
    return result if isinstance(result, dict) else None


# ---------------------------------------------------------------------------
# Result translators — reconstruct Python dataclasses from Rust to_dict
# payloads. Every translator raises on a missing/mismatched field so the
# caller falls back to the Python body rather than fabricating a result.
# ---------------------------------------------------------------------------


def _require_str(payload: dict[str, Any], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str):
        raise ValueError(f"missing or non-string field: {key}")
    return value


def _require_guard_action(payload: dict[str, Any], key: str) -> GuardAction:
    value = _require_str(payload, key)
    if value not in get_args(GuardAction):
        raise ValueError(f"invalid guard action: {key}")
    return cast(GuardAction, value)


def _require_int(payload: dict[str, Any], key: str) -> int:
    value = payload.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"missing or non-int field: {key}")
    return value


def _require_list(payload: dict[str, Any], key: str) -> list[Any]:
    value = payload.get(key)
    if not isinstance(value, list):
        raise ValueError(f"missing or non-list field: {key}")
    return value


def _require_dict(payload: dict[str, Any], key: str) -> dict[str, Any]:
    value = payload.get(key)
    if not isinstance(value, dict):
        raise ValueError(f"missing or non-dict field: {key}")
    return value


def _positive_proof(payload: dict[str, Any]) -> PositiveProof:
    from .runtime.effect_contract import ProofRequirement, ProofRoute
    from .runtime.effect_decision import PositiveProof

    route_str = _require_str(payload, "route")
    binding_digest = _require_str(payload, "binding_digest")
    raw_reqs = _require_list(payload, "satisfied_requirements")
    enforced = payload.get("enforced")
    if not isinstance(enforced, bool):
        raise ValueError("missing or non-bool field: enforced")
    return PositiveProof(
        route=ProofRoute(route_str),
        binding_digest=binding_digest,
        satisfied_requirements=frozenset(ProofRequirement(r) for r in raw_reqs),
        enforced=enforced,
    )


def _decision_reason(item: dict[str, Any]) -> DecisionReason:
    from .runtime.effect_decision import DecisionFactorSource, DecisionReason

    source = _require_str(item, "source")
    reason_code = _require_str(item, "reason_code")
    action_floor = _require_guard_action(item, "action_floor")
    segment_ref = item.get("segment_ref")
    operation_ref = item.get("operation_ref")
    return DecisionReason(
        source=DecisionFactorSource(source),
        reason_code=reason_code,
        action_floor=action_floor,
        segment_ref=segment_ref if isinstance(segment_ref, str) else None,
        operation_ref=operation_ref if isinstance(operation_ref, str) else None,
    )


def _effect_decision(payload: dict[str, Any]) -> EffectDecision:
    from .runtime.effect_contract import ProofRoute
    from .runtime.effect_decision import EffectDecision, FinalDisposition

    action = _require_guard_action(payload, "action")
    disposition = _require_str(payload, "disposition")
    raw_routes = _require_list(payload, "proof_routes")
    raw_controlling = _require_list(payload, "controlling_reasons")
    raw_reasons = _require_list(payload, "reasons")
    return EffectDecision(
        action=action,
        disposition=FinalDisposition(disposition),
        controlling_reasons=tuple(_decision_reason(r) for r in raw_controlling),
        reasons=tuple(_decision_reason(r) for r in raw_reasons),
        proof_routes=frozenset(ProofRoute(r) for r in raw_routes),
    )


def _common_result_fields(payload: dict[str, Any]) -> dict[str, Any]:
    attestation = _require_dict(payload, "attestation")
    return {
        "exit_code": _require_int(attestation, "exit_code"),
        "stdout": _require_str(payload, "stdout"),
        "stderr": _require_str(payload, "stderr"),
        "proof": _positive_proof(_require_dict(payload, "proof")),
        "decision": _effect_decision(_require_dict(payload, "decision")),
    }


def _contained_runner_result(payload: dict[str, Any]) -> ContainedRunnerResult:
    from .contained_runner_result import ContainedRunnerResult

    fields = _common_result_fields(payload)
    return ContainedRunnerResult(**fields, operation_id=_require_str(payload, "operation_id"))


def _contained_workspace_write_result(payload: dict[str, Any]) -> ContainedWorkspaceWriteResult:
    from .contained_workspace_write_execution import (
        ContainedWorkspaceWriteResult,
        ContainedWriteOperation,
    )

    fields = _common_result_fields(payload)
    op_raw = _require_str(payload, "operation_id")
    if op_raw not in get_args(ContainedWriteOperation):
        raise ValueError("invalid contained write operation")
    output_digest = payload.get("output_digest")
    return ContainedWorkspaceWriteResult(
        **fields,
        operation_id=cast(ContainedWriteOperation, op_raw),
        output_digest=output_digest if isinstance(output_digest, str) else None,
    )


# ---------------------------------------------------------------------------
# Prompt-analysis op (RTM-019)
# ---------------------------------------------------------------------------


def prompt_analyze_native(
    subop: str,
    *,
    guard_home: Path,
    prompt_text: str | None = None,
    request_class: str | None = None,
    matched_text: str | None = None,
    harness: str | None = None,
    config_path: str | None = None,
    requests: Sequence[Mapping[str, object]] | None = None,
    artifacts: Sequence[Mapping[str, object]] | None = None,
    prior_policy_present: bool | None = None,
    approved_classes: Sequence[str] | None = None,
    timeout_seconds: float = 10.0,
) -> object:
    """Subop-multiplexed `prompt_analyze` resident op (RTM-019).

    Returns the decoded ``result`` payload (request dicts, artifact dicts,
    bool, or string per subop), or ``None`` on transport failure / missing
    feature. The prompt client must stop the operation on missing authority.
    """
    if requests is not None and (
        not isinstance(requests, Sequence)
        or isinstance(requests, (str, bytes, bytearray))
        or not all(isinstance(item, Mapping) for item in requests)
    ):
        return None
    if artifacts is not None and (
        not isinstance(artifacts, Sequence)
        or isinstance(artifacts, (str, bytes, bytearray))
        or not all(isinstance(item, Mapping) for item in artifacts)
    ):
        return None
    if approved_classes is not None and (
        not isinstance(approved_classes, Sequence)
        or isinstance(approved_classes, (str, bytes, bytearray))
        or not all(isinstance(item, str) for item in approved_classes)
    ):
        return None
    request: dict[str, object] = {
        "schema": "guard-prompt-analyze-request.v1",
        "request_id": _request_id("prompt_analyze"),
        "subop": subop,
        "prompt_text": prompt_text,
        "request_class": request_class,
        "matched_text": matched_text,
        "harness": harness,
        "config_path": config_path,
        "requests": [dict(r) for r in requests] if requests is not None else None,
        "artifacts": [dict(a) for a in artifacts] if artifacts is not None else None,
        "prior_policy_present": prior_policy_present,
        "approved_classes": list(approved_classes) if approved_classes is not None else None,
        "guard_home": str(guard_home),
    }
    decoded = _resident_request(
        operation="prompt_analyze",
        request=request,
        guard_home=guard_home,
        timeout_seconds=timeout_seconds,
        required_feature=_PROMPT_ANALYZE_FEATURE,
    )
    if decoded is None:
        return None
    return decoded.get("result")


def mcp_stdio_session_open_native(
    argv: Sequence[str],
    *,
    session_id: str,
    home_dir: Path | None = None,
    cwd: Path | None = None,
    extra_env: Mapping[str, str] | None = None,
    guard_home: Path,
    timeout_seconds: float = 10.0,
) -> dict[str, object] | None:
    request: dict[str, object] = {
        "schema": _MCP_STDIO_SESSION_OPEN_SCHEMA,
        "session_id": session_id,
        "owner_pid": os.getpid(),
        "argv": list(argv),
        "extra_env": dict(extra_env) if extra_env else None,
        "home_dir": str(home_dir) if home_dir else None,
        "cwd": str(cwd) if cwd else None,
    }
    return _resident_request(
        operation="mcp_stdio_session_open",
        request=request,
        guard_home=guard_home,
        timeout_seconds=timeout_seconds,
        required_feature=_MCP_STDIO_SESSION_FEATURE,
        response_schema=_MCP_STDIO_SESSION_RESULT_SCHEMA,
    )


def mcp_stdio_session_send_native(
    session_id: str,
    message: Mapping[str, object],
    *,
    guard_home: Path,
    timeout_seconds: float = 10.0,
) -> dict[str, object] | None:
    request: dict[str, object] = {
        "schema": _MCP_STDIO_SESSION_IO_SCHEMA,
        "session_id": session_id,
        "message": dict(message),
    }
    return _resident_request(
        operation="mcp_stdio_session_send",
        request=request,
        guard_home=guard_home,
        timeout_seconds=timeout_seconds,
        required_feature=_MCP_STDIO_SESSION_FEATURE,
        response_schema=_MCP_STDIO_SESSION_RESULT_SCHEMA,
    )


def mcp_stdio_session_recv_native(
    session_id: str,
    *,
    guard_home: Path,
    timeout_seconds: float = 30.0,
    await_request_id: object = None,
    poll_only: bool = False,
) -> dict[str, object] | None:
    request: dict[str, object] = {
        "schema": _MCP_STDIO_SESSION_IO_SCHEMA,
        "session_id": session_id,
        "timeout_ms": int(timeout_seconds * 1000),
        "await_request_id": await_request_id,
        "poll_only": poll_only,
    }
    return _resident_request(
        operation="mcp_stdio_session_recv",
        request=request,
        guard_home=guard_home,
        timeout_seconds=timeout_seconds if poll_only else timeout_seconds + 2.0,
        required_feature=_MCP_STDIO_SESSION_FEATURE,
        response_schema=_MCP_STDIO_SESSION_RESULT_SCHEMA,
    )


def mcp_stdio_session_close_native(
    session_id: str,
    *,
    guard_home: Path,
    timeout_seconds: float = 5.0,
) -> dict[str, object] | None:
    request: dict[str, object] = {
        "schema": _MCP_STDIO_SESSION_IO_SCHEMA,
        "session_id": session_id,
    }
    return _resident_request(
        operation="mcp_stdio_session_close",
        request=request,
        guard_home=guard_home,
        timeout_seconds=timeout_seconds,
        required_feature=_MCP_STDIO_SESSION_FEATURE,
        response_schema=_MCP_STDIO_SESSION_RESULT_SCHEMA,
    )
