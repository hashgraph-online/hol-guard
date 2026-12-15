"""Encode the daemon hook request for native envelope materialization."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path

from .hook_execution_environment import HOOK_EXECUTION_ENVIRONMENT_KEY

_MAX_REQUEST_BYTES = 6 * 1024 * 1024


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
