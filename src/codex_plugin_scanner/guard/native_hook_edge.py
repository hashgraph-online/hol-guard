"""Raw hook-envelope bridge to the package-bound Rust edge."""

from __future__ import annotations

import json
import re
import time
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, cast

from .hook_execution_environment import HOOK_EXECUTION_ENVIRONMENT_KEY
from .native_approval_errors import resident_refusal_code
from .native_payload_facts import current_hook_execution_environment
from .native_post_tool_evidence import POST_TOOL_EVIDENCE_ACK_FEATURE, PRE_SEND_REFUSALS, PostToolEvidenceAttempt
from .native_resident_client import (
    native_resident_client_failure_code,
    native_resident_client_request,
    record_native_resident_client_failure_code,
)
from .native_review_payload_facts import review_payload_facts
from .native_runtime import NativeRuntimeStatus, _isolated_environment, native_runtime_status
from .native_runtime_resilience import (
    native_record_resident_failure,
    native_record_resident_success,
)

_EDGE_FEATURE = "hook-envelope-v2"
_NATIVE_ENVELOPE_FEATURE = "native-hook-edge-envelope-v1"
_CLIENT_FEATURE = "native-resident-client-v1"
_RESPONSE_FEATURE = "hook-harness-response-v1"
# Python no longer re-checks the edge result or receipt; only a resident that
# checks its own answer may be trusted with it.
_SELF_CHECK_FEATURE = "edge-self-check-v1"
# The edge answers the Oh My Pi / Pi structured-output mediation itself from
# the resident-authenticated direct-lane binding.
STRUCTURED_OUTPUT_FEATURE = "edge-structured-output-v1"
STRUCTURED_OUTPUT_BINDING_FEATURE = "edge-structured-output-binding-v1"
_UNSUPPORTED_EVENT_CODE = "native_hook_event_unsupported"
_MAX_REQUEST_BYTES = 6 * 1024 * 1024
_LOCAL_CLI_RULE_FEATURE = "edge-local-cli-rule-v1"
_LOCAL_CLI_RULE_STAMP_FEATURE = "edge-local-cli-rule-stamp-v1"
# The custom extension rule is read after the review, and identifying a
# launch can take seconds. It once had its own request with this timeout;
# the edge keeps that allowance rather than spending the review's budget.
_LOCAL_CLI_RULE_SECONDS = 5.0
# The edge proves a review's policy binding, retry binding and exact-action
# token beside the custom extension rule when the rules carry the daemon's
# extension-control digest.
_REVIEW_EVIDENCE_FEATURE = "edge-review-evidence-v1"
_REVIEW_EVIDENCE_KEYS = frozenset({"policy_binding_valid", "binding", "token", "once_only_reason"})
_REVIEW_PAYLOAD_FACTS_FEATURE = "edge-review-payload-facts-v1"
# The edge rewrites a call it routes to the contained sink itself when the
# envelope carries the argv that starts Guard's CLI: `routed` means the
# response runs the call in the sink, `kept` that the receipt stands.
_CONTAINMENT_REWRITES = frozenset({"routed", "kept"})
# The resident echoes the envelope's request id verbatim and stamps the same
# id on the receipt, so an id minted here names one request and no other.
_REQUEST_BINDING_FEATURE = "edge-request-binding-v1"
_RUST_REQUEST_ID_PROBE_SCHEMA = "hol-guard.transition-hook-probe.v1"


def _rust_owns_request_identity(payload: Mapping[str, object]) -> bool:
    """Leave transition-probe identity derivation to the Rust edge.

    The probe is diagnostic input. The Python adapter must not parse or mint a
    competing request identity when the Rust edge can validate the probe and
    stamp the receipt from it.
    """

    probe = payload.get("guard_transition_probe")
    return isinstance(probe, Mapping) and probe.get("schema") == _RUST_REQUEST_ID_PROBE_SCHEMA


def _rust_probe_request_id(payload: Mapping[str, object]) -> str | None:
    """Return the safe response identity named by a Rust-owned probe."""

    probe = payload.get("guard_transition_probe")
    if not isinstance(probe, Mapping) or probe.get("schema") != _RUST_REQUEST_ID_PROBE_SCHEMA:
        return None
    request_id = probe.get("request_id")
    return (
        request_id if isinstance(request_id, str) and re.fullmatch(r"[a-z0-9][a-z0-9_.:-]{0,255}", request_id) else ""
    )


def _capture_deadline(deadline: float | None) -> tuple[float, int]:
    now = time.monotonic()
    effective_deadline = deadline if deadline is not None else now + 0.75
    budget_ms = max(1, min(9_000, int((effective_deadline - now) * 1_000)))
    return effective_deadline, budget_ms


def _native_error_code(payload: object) -> str | None:
    """Accept only the resident's finite error envelope for local diagnostics."""
    return resident_refusal_code(payload)


def review_evidence_parts(
    evidence: Mapping[str, object] | None,
) -> tuple[bool, str | None, str | None, str | None] | None:
    """Decode the policy binding, retry binding and identity checked by the edge."""

    if evidence is None or evidence.keys() - {"payload_facts"} != _REVIEW_EVIDENCE_KEYS:
        return None
    if "payload_facts" in evidence and review_payload_facts(evidence) is None:
        return None
    valid = evidence["policy_binding_valid"]
    binding, token, reason = evidence["binding"], evidence["token"], evidence["once_only_reason"]
    if (
        not isinstance(valid, bool)
        or not isinstance(binding, str | None)
        or not isinstance(token, str | None)
        or not isinstance(reason, str | None)
        or (token is None) == (reason is None)
    ):
        return None
    return valid, binding, token, reason


def _decode_edge(payload: object) -> dict[str, Any] | None:
    required = {
        "schema",
        "authority",
        "harness",
        "event_name",
        "payload_kind",
        "result",
        "receipt",
    }
    allowed = required | {
        "request_id",
        "harness_response",
        "requires_approval",
        "recording_only_response",
        "local_cli_rule_blocked",
        "containment_route",
        "containment_rewrite",
        "local_cli_rule",
        "review_evidence",
        "receipt_recorded",
        "activity_recorded",
        "post_tool_discovery_recorded",
        "transition_hook_observation",
        "exact_command_block",
    }
    if not isinstance(payload, dict) or not required <= set(payload) or set(payload) - allowed:
        return None
    event_name = payload.get("event_name")
    payload_kind = payload.get("payload_kind")
    if (
        payload.get("schema") != "guard-hook-edge-result.v2"
        or payload.get("authority") != "rust"
        or not isinstance(event_name, str)
        or event_name not in {"PreToolUse", "PostToolUse", "UserPromptSubmit"}
        or not isinstance(payload_kind, str)
        or payload_kind not in {"inline", "source_file_ref", "encrypted_payload_ref"}
        or not isinstance(payload.get("harness"), str)
        or not payload["harness"]
        or len(payload["harness"]) > 64
        or not isinstance(payload.get("result"), dict)
        or not isinstance(payload.get("harness_response"), dict)
        or not isinstance(payload.get("requires_approval"), bool)
        or not isinstance(payload.get("recording_only_response"), bool)
        or (
            payload.get("local_cli_rule_blocked") is not None
            and not isinstance(payload.get("local_cli_rule_blocked"), bool)
        )
        or not isinstance(payload.get("receipt_recorded", False), bool)
        or not isinstance(payload.get("activity_recorded", False), bool)
        or not isinstance(payload.get("post_tool_discovery_recorded", False), bool)
        or (payload.get("post_tool_discovery_recorded") is True and event_name != "PostToolUse")
        or not isinstance(payload.get("exact_command_block", False), bool)
    ):
        return None
    # Every resident stamps its containment route; an edge without one would
    # skip containment, so it is refused rather than read as `none`. An older
    # resident may still stamp `grant`, which nothing routes on any more.
    route = payload.get("containment_route")
    if not isinstance(route, str) or route not in {"none", "sink", "grant"}:
        return None
    rewrite = payload.get("containment_rewrite")
    if rewrite is not None and (
        route != "sink" or not isinstance(rewrite, str) or rewrite not in _CONTAINMENT_REWRITES
    ):
        return None
    receipt = payload.get("receipt")
    if not isinstance(receipt, dict) or not isinstance(receipt.get("request_id"), str):
        return None
    rule = payload.get("local_cli_rule")
    if rule is not None and (
        not isinstance(rule, dict)
        or set(rule) != {"blocked", "harness_response"}
        or not isinstance(rule["blocked"], bool)
        or not isinstance(rule["harness_response"], dict)
    ):
        return None
    blocked_stamp = payload.get("local_cli_rule_blocked")
    if rule is None:
        if blocked_stamp is not None:
            return None
    elif blocked_stamp != rule["blocked"]:
        return None
    evidence = payload.get("review_evidence")
    if evidence is not None and (not isinstance(evidence, dict) or review_evidence_parts(evidence) is None):
        return None
    observation = payload.get("transition_hook_observation")
    if observation is not None and not isinstance(observation, dict):
        return None
    return payload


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
) -> bytes | None:
    raw_payload = dict(payload)
    caller_context = raw_payload.pop(HOOK_EXECUTION_ENVIRONMENT_KEY, None)
    envelope: dict[str, object] = {
        "schema": "guard-hook-edge-client.v1" if native_envelope else "guard-hook-envelope.v2",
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
        "source": {
            "cwd": str(cwd) if cwd is not None else None,
            "home_dir": str(home_dir),
            "guard_home": str(guard_home),
            "source_ref_external_allowed": source_ref_external_allowed,
        },
    }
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
        cast(dict[str, Any], envelope["source"])["execution_environment"] = dict(caller_context)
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
    event_key = event.strip().lower().replace("_", "").replace("-", "")
    required_features = {_EDGE_FEATURE, _CLIENT_FEATURE, _RESPONSE_FEATURE, _SELF_CHECK_FEATURE}
    normalized_harness = harness.strip().lower().replace("_", "-")
    if event_key in {
        "posttool",
        "posttooluse",
        "posttoolcall",
        "aftershellexecution",
        "afterreadfile",
        "afterwritefile",
        "aftermcpexecution",
    } and normalized_harness in {"pi", "pi-agent", "pi-coding-agent", "omp", "oh-my-pi"}:
        # The resident resolves the managed structured-output view from its
        # authenticated direct-lane binding. Older residents without that
        # binding capability cannot be trusted with this hook path.
        required_features.add(STRUCTURED_OUTPUT_BINDING_FEATURE)
    elif structured_output_config is not None:
        # Compatibility callers that still carry the view use the original
        # envelope capability until their caller is migrated.
        required_features.add(STRUCTURED_OUTPUT_FEATURE)
    if event_key in {
        "pretool",
        "pretooluse",
        "beforeshellexecution",
        "beforereadfile",
        "beforewritefile",
        "beforemcpexecution",
        "userpromptsubmit",
        "userpromptsubmitted",
        "prompt",
    }:
        required_features.add("pre-tool-generic-authority-v1")
        if event_key not in {"userpromptsubmit", "userpromptsubmitted", "prompt"}:
            required_features.add("git-execution-context-v1")
            if local_cli_rules is not None:
                required_features.add(_LOCAL_CLI_RULE_FEATURE)
                required_features.add(_LOCAL_CLI_RULE_STAMP_FEATURE)
                if local_cli_rules.get("exact_action_control_digest") is not None:
                    required_features.add(_REVIEW_EVIDENCE_FEATURE)
                    required_features.add(_REVIEW_PAYLOAD_FACTS_FEATURE)
    tool_call = "git-execution-context-v1" in required_features
    if _LOCAL_CLI_RULE_FEATURE not in required_features:
        # Only a tool call has a custom extension rule to settle.
        local_cli_rules = None
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or not required_features <= set(status.capabilities.features)
    ):
        return None
    native_envelope = _NATIVE_ENVELOPE_FEATURE in status.capabilities.features
    if local_cli_rules is not None and _REVIEW_PAYLOAD_FACTS_FEATURE in required_features and not native_envelope:
        local_cli_rules = {**local_cli_rules, "review_payload_facts": True}
    rust_probe_request_id = _rust_probe_request_id(payload)
    if rust_probe_request_id == "":
        return None
    # Older residents have the envelope field but cannot queue daemon activity
    # from the edge. Leave the request unasked so Python keeps its compatibility
    # fallback instead of sending an unsupported capability.
    record_activity = record_activity and "edge-activity-record-v1" in status.capabilities.features
    post_tool_evidence_ack = (
        post_tool_evidence is not None
        and native_envelope
        and (record_activity or record_receipt)
        and POST_TOOL_EVIDENCE_ACK_FEATURE in status.capabilities.features
    )
    record_pre_tool_activity = (
        record_pre_tool_activity and "edge-pre-tool-activity-record-v1" in status.capabilities.features
    )
    # Bind this call's answer to this call. Without an id of its own a review
    # can only trust the stream it borrowed to have carried one request at a
    # time; with one, an answer naming a different request -- or naming none --
    # is a desynchronised stream rather than this review's verdict. The id is
    # transport identity: nothing here reads or recomputes the verdict.
    bound_request_id = request_id
    if (
        bound_request_id is None
        and _REQUEST_BINDING_FEATURE in status.capabilities.features
        and not _rust_owns_request_identity(payload)
    ):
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
    execution_context_supported = "git-execution-context-v1" in status.capabilities.features
    # An absent stamp belongs to a local caller. A worker can explicitly relay
    # None when it did not receive the caller's environment.
    if execution_context_supported and HOOK_EXECUTION_ENVIRONMENT_KEY not in payload:
        context = current_hook_execution_environment(deadline=deadline_monotonic)
        payload = {**payload, HOOK_EXECUTION_ENVIRONMENT_KEY: context}
        _, deadline_budget_ms = _capture_deadline(deadline_monotonic)
    encoded = _encode_hook_envelope(
        payload=payload,
        harness=harness,
        event=event,
        guard_home=guard_home,
        home_dir=home_dir,
        cwd=cwd,
        source_ref_external_allowed=source_ref_external_allowed,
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
            deadline_monotonic=deadline_monotonic + (_LOCAL_CLI_RULE_SECONDS if local_cli_rules is not None else 0.0),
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
            and native_resident_client_failure_code() not in PRE_SEND_REFUSALS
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
        decoded = _decode_edge(response_payload)
    except (UnicodeDecodeError, json.JSONDecodeError):
        decoded = None
    expected_request_id = bound_request_id if bound_request_id is not None else rust_probe_request_id
    if decoded is None or (
        expected_request_id is not None
        and (
            decoded.get("request_id") != expected_request_id or decoded["receipt"]["request_id"] != expected_request_id
        )
    ):
        if (
            post_tool_evidence_ack
            and post_tool_evidence is not None
            and error_code
            not in {
                "native_policy_snapshot_not_current",
                "native_business_source_mutation_in_progress",
                "native_request_schema_unsupported",
            }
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
