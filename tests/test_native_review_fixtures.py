"""Shared native-review receipt fixtures; no production identity authority."""

import copy
import hashlib
import json
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.store import GuardStore
from tests import native_review_evidence_support as review_evidence_support
from tests.native_pretool_edge_fixtures import canonical_receipt_bytes


def _edge(harness: str, *, url: str = "https://example.test", action_type: str = "network") -> dict[str, object]:
    return {
        "schema": "guard-hook-edge-result.v2",
        "authority": "rust",
        "harness": harness,
        "event_name": "PreToolUse",
        "payload_kind": "inline",
        "requires_approval": True,
        "recording_only_response": False,
        "result": {
            "schema": "guard-pre-tool-result.v1",
            "version": 1,
            "authority": "rust",
            "action": {"action_type": action_type},
            "decision": "deny",
            "policy_action": "review",
            "minimum_action": "review",
            "reason_code": "native_pre_tool_unknown_review" if action_type == "unknown" else "native_network_review",
            "reason": "HOL Guard requires review before this network action can execute.",
        },
        "harness_response": {
            "decision": "deny",
            "reason": "HOL Guard requires review before this network action can execute.",
            "policy_action": "review",
        },
    }


# The root payload keys a harness's retry replaces for the same action, as in
# `request_payload_identity` (rust/crates/guard-runtime/src/edge_identity.rs).
TRANSPORT_CALL_ID_KEYS = {
    "pi": ("tool_call_id",),
    "omp": ("tool_call_id",),
    "claude-code": ("tool_use_id", "prompt_id"),
    "codex": ("tool_use_id", "turn_id"),
    "cursor": ("generation_id", "tool_use_id"),
    "zcode": ("tool_use_id", "toolCallId", "turnId"),
}


# The root payload keys that carry a harness's own session identity. Cursor
# spells its session `conversation_id` and never sends `session_id`.
SESSION_IDENTITY_KEYS = {
    "cursor": ("session_id", "conversation_id", "conversationId"),
}
DEFAULT_SESSION_IDENTITY_KEYS = ("session_id",)


def request_digest_for_fixture(harness: str, payload: object, workspace: object) -> str:
    """Shared receipt fixture implementation, not a pytest test function."""
    semantic = dict(payload) if isinstance(payload, dict) else payload
    if isinstance(semantic, dict):
        session_keys = SESSION_IDENTITY_KEYS.get(harness, DEFAULT_SESSION_IDENTITY_KEYS)
        if any(isinstance(semantic.get(key), str) and semantic[key] for key in session_keys):
            for key in TRANSPORT_CALL_ID_KEYS.get(harness, ()):
                semantic.pop(key, None)
            # Claude Code's Bash and PowerShell `description` is a label for
            # the person watching; the shell never sees it. Rust's
            # `drop_retry_label`.
            tool_input = semantic.get("tool_input")
            if (
                harness == "claude-code"
                and semantic.get("tool_name") in {"Bash", "PowerShell"}
                and isinstance(tool_input, dict)
                and isinstance(tool_input.get("description"), str)
            ):
                semantic["tool_input"] = {key: value for key, value in tool_input.items() if key != "description"}
        for key in (
            "event",
            "eventName",
            "hook_event_name",
            "hookEventName",
            "hook_name",
            "hookName",
            "timestamp",
            "timestamp_ms",
            "timestampMs",
            "created_at",
            "createdAt",
            "received_at",
            "receivedAt",
        ):
            semantic.pop(key, None)
    encoded = json.dumps(
        {"harness": harness, "payload": semantic, "workspace": str(workspace) if workspace is not None else None},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


def _worker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, edge: dict[str, object]) -> tuple[HookWorker, GuardStore]:

    def review_raw_hook_native(*_args: object, **kwargs: object) -> dict[str, object]:
        rendered = copy.deepcopy(edge)
        result = rendered["result"]
        assert isinstance(result, dict)
        harness = str(rendered["harness"])
        workspace = kwargs.get("cwd")
        digest = request_digest_for_fixture(harness, kwargs.get("payload"), workspace)
        receipt = {
            "schema": "guard-native-hook-decision-receipt.v1",
            "version": 1,
            "authority": "rust",
            "decision_id": "0" * 64,
            "request_id": f"sha256:{digest}",
            "request_digest": digest,
            "harness": harness,
            "event_name": "PreToolUse",
            "payload_kind": "inline",
            "policy_generation": 1,
            "policy_digest": None,
            "rule_digest": None,
            "runtime_identity": None,
            "decision": result["decision"],
            "model_output_action": "not_applicable",
            "policy_action": result["policy_action"],
            "observed_policy_action": None,
            "reason_code": result["reason_code"],
            "workspace_bound": workspace is not None,
            "source_ref_external_allowed": False,
            "reviewed_output_sha256": None,
            "observe_mode": False,
            "deadline_budget_ms": None,
        }
        receipt["decision_id"] = hashlib.sha256(canonical_receipt_bytes(receipt)).hexdigest()
        rendered["receipt"] = receipt
        return review_evidence_support.with_review_evidence(rendered, **kwargs)

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native",
        review_raw_hook_native,
    )
    store = GuardStore(tmp_path / "guard-home")
    from codex_plugin_scanner.guard.config import update_guard_settings

    update_guard_settings(store.guard_home, {"blocked_request_mode": "ask"})
    store.upsert_runtime_state(
        session_id="native-review",
        daemon_host="127.0.0.1",
        daemon_port=4781,
        started_at="2026-09-05T00:00:00+00:00",
        last_heartbeat_at="2026-09-05T00:00:00+00:00",
    )
    return HookWorker(store=store), store
