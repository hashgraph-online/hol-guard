"""Shared synthetic direct hook edge responses."""

_EDGE: dict[str, object] = {
    "schema": "guard-hook-edge-result.v2",
    "authority": "rust",
    "harness": "codex",
    "event_name": "PreToolUse",
    "payload_kind": "inline",
    "requires_approval": False,
    "recording_only_response": False,
    "result": {"decision": "allow", "minimum_action": "allow", "policy_action": "allow"},
    "receipt": {"request_id": "req-1", "decision_id": "a" * 64},
    "harness_response": {"policy_action": "allow"},
    "containment_route": "none",
}

_LIFECYCLE_EDGE = {"harness_response": {"hookSpecificOutput": {"hookEventName": "PermissionRequest"}}}
