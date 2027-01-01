"""Watch/observe records native decisions without stopping the harness."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard.hook_review import hook_worker_unavailable as outage_transport
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.native_runtime import NativeRuntimeStatus
from codex_plugin_scanner.guard.store import GuardStore
from tests.hook_transport_support import bind_standalone


def test_workspace_outage_lookup_uses_the_remaining_hook_budget(tmp_path, monkeypatch) -> None:
    _check_workspace_outage_lookup(tmp_path, monkeypatch, expired=False)


def test_expired_workspace_outage_keeps_the_base_fail_safe(tmp_path, monkeypatch) -> None:
    _check_workspace_outage_lookup(tmp_path, monkeypatch, expired=True)


def _check_workspace_outage_lookup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, expired: bool) -> None:
    from time import monotonic

    from codex_plugin_scanner.guard.hook_review import hook_worker_native_evidence as evidence

    deadline = monotonic() + 5.0
    writer = Mock()
    worker = HookWorker(store=GuardStore(tmp_path), activity_writer=writer)
    response = {"decision": "block"}
    renderer = Mock(return_value={"event_name": "PreToolUse", "response": response, "activity_recorded": expired})
    monkeypatch.setattr(outage_transport, "native_unavailable_event_response", renderer)
    monkeypatch.setattr(evidence, "monotonic", lambda: deadline + 1 if expired else deadline - 1)
    monkeypatch.setattr(worker, "_apply_structured_unavailable_overlay", lambda answer, **_kwargs: answer)
    workspace = tmp_path / "workspace"

    assert (
        evidence._record_unavailable_native(
            worker,
            {"hook_event_name": "PreToolUse"},
            harness="codex",
            event_name="PreToolUse",
            reason_code="native_pre_tool_unavailable",
            guard_home=tmp_path,
            structured_outage=evidence.StructuredOutage(workspace, deadline),
        )
        == response
    )
    sent = renderer.call_args.kwargs
    assert sent["deadline"] == (None if expired else deadline)
    assert sent.get("workspace") == (None if expired else str(workspace))
    assert "record_pre_tool_activity" not in sent
    assert writer.submit_hook_edge_evidence.call_count == (0 if expired else 1)


def test_replacement_watch_answer_invalidates_original_delivery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard.hook_review import hook_worker_native_evidence as evidence

    worker = HookWorker(store=GuardStore(tmp_path), activity_writer=Mock())
    original = {"decision": "allow"}
    reply: dict[str, object] = {
        "event_name": "PreToolUse",
        "response": original,
        "structured_outage_response": dict(original),
        "structured_outage": {},
    }
    monkeypatch.setattr(outage_transport, "native_unavailable_event_response", Mock(return_value=reply))
    overlay = Mock(side_effect=AssertionError("the native driver already settled the overlay"))
    monkeypatch.setattr(worker, "_apply_structured_unavailable_overlay", overlay)

    def render() -> dict[str, object]:
        return evidence._record_unavailable_native(
            worker,
            {"hook_event_name": "PreToolUse"},
            harness="codex",
            event_name="PreToolUse",
            reason_code="native_pre_tool_unavailable",
            guard_home=tmp_path,
            refresh={"code": "native_policy_snapshot_not_current", "recording": True},
            structured_outage=evidence.StructuredOutage(tmp_path, None),
        )

    replacement = render()
    assert replacement != original
    specific = replacement["hookSpecificOutput"]
    assert isinstance(specific, dict) and specific["permissionDecision"] == "allow"
    reply["response"] = dict(replacement)
    reply["structured_outage_response"] = dict(replacement)
    assert render() == replacement
    reply["response"] = original
    reply["structured_outage_response"] = dict(original)
    reply["watch_continue"] = True
    assert render() == reply["structured_outage_response"]
    overlay.assert_not_called()


def _native_allow(command: str) -> dict[str, Any]:
    return {
        "authority": "rust",
        "decision": "allow",
        "minimum_action": "allow",
        "policy_action": "allow",
        "reason_code": "native_exact_safe_command",
        "reason": "The Rust command authority proved this bounded command explicitly benign.",
        "explicitly_benign": True,
        "command_model": {"normalized_text": command},
    }


def _native_block(command: str) -> dict[str, Any]:
    return {
        "authority": "rust",
        "decision": "deny",
        "minimum_action": "block",
        "policy_action": "block",
        "reason_code": "native_destructive_command",
        "reason": "HOL Guard blocked a destructive command before execution.",
        "explicitly_benign": False,
        "command_model": {"normalized_text": command},
    }


def _native_generic_block() -> dict[str, Any]:
    return {
        "schema": "guard-pre-tool-result.v1",
        "version": 1,
        "authority": "rust",
        "action": {
            "schema": "guard-pre-tool-action.v1",
            "version": 1,
            "harness": "cursor",
            "event": "PreToolUse",
            "action_type": "process_service",
            "operation": "stop",
            "bounded": True,
            "sensitive_target": False,
        },
        "decision": "deny",
        "minimum_action": "block",
        "policy_action": "block",
        "reason_code": "native_process_service_dangerous",
        "reason": "HOL Guard blocked a destructive process or service action before execution.",
        "explicitly_benign": False,
    }


def _write_watch_config(guard_home: Path) -> None:
    guard_home.mkdir(parents=True, exist_ok=True)
    (guard_home / "config.toml").write_text(
        'mode = "observe"\nprotection_posture = "watch"\n',
        encoding="utf-8",
    )


def test_hook_worker_watch_native_block_records_without_stopping(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    _write_watch_config(guard_home)
    captured: dict[str, object] = {}

    def native_block_edge(*_args: object, **kwargs: object) -> dict[str, object]:
        captured.update(kwargs)
        return {
            "event_name": "PreToolUse",
            "harness": "cursor",
            "result": _native_generic_block(),
            "harness_response": {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                    "permissionDecisionReason": "HOL Guard recorded this action under Watch.",
                },
                "policy_action": "warn",
            },
        }

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native",
        native_block_edge,
    )
    worker = HookWorker(store=GuardStore(guard_home))
    monkeypatch.setattr(worker, "_native_policy_snapshot", lambda _workspace, **_kwargs: {"mode": "observe"})
    try:
        result = worker.review_http_payload(
            payload={"hook_event_name": "PreToolUse", "tool_input": {"command": "rm -rf /"}},
            params={},
            default_harness="cursor",
            home_dir=tmp_path / "home",
            guard_home=guard_home,
            workspace=tmp_path / "workspace",
        )
    finally:
        worker.close()
    assert captured["observe_mode"] is True
    hook_output = result["hookSpecificOutput"]
    assert isinstance(hook_output, dict)
    assert hook_output["permissionDecision"] == "allow"
    assert result["policy_action"] == "warn"


def test_hook_worker_watch_native_unavailable_denies_without_cli_escape(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    _write_watch_config(guard_home)
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native",
        lambda *_args, **_kwargs: None,
    )
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.native_runtime_status",
        lambda: NativeRuntimeStatus(
            mode="auto",
            available=False,
            compatible=False,
            reason="missing",
        ),
    )
    worker = HookWorker(store=GuardStore(guard_home))
    monkeypatch.setattr(worker, "_native_policy_snapshot", lambda _workspace, **_kwargs: {"mode": "observe"})
    result = worker.review_http_payload(
        payload={"hook_event_name": "PreToolUse", "tool_input": {"command": "pwd"}},
        params={},
        default_harness="cursor",
        home_dir=tmp_path / "home",
        guard_home=guard_home,
        workspace=tmp_path / "workspace",
    )
    assert result["reason_code"] == "native_pre_tool_unavailable"
    assert result["policy_action"] == "block"
    hook_output = result["hookSpecificOutput"]
    assert isinstance(hook_output, dict)
    assert hook_output["permissionDecision"] == "deny"


def test_hook_worker_watch_native_unavailable_denies_network(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    _write_watch_config(guard_home)
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native",
        lambda *_args, **_kwargs: None,
    )
    worker = HookWorker(store=GuardStore(guard_home))
    monkeypatch.setattr(worker, "_native_policy_snapshot", lambda _workspace, **_kwargs: {"mode": "observe"})
    result = worker.review_http_payload(
        payload={"hook_event_name": "PreToolUse", "tool_input": {"command": "curl https://example.test"}},
        params={},
        default_harness="grok",
        home_dir=tmp_path / "home",
        guard_home=guard_home,
        workspace=tmp_path / "workspace",
    )
    assert result["decision"] == "deny"
    assert result["policy_action"] == "block"
    assert result["reason_code"] == "native_pre_tool_unavailable"


def test_hook_worker_enforce_native_unavailable_still_pauses_network(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    guard_home.mkdir(parents=True, exist_ok=True)
    (guard_home / "config.toml").write_text(
        'mode = "enforce"\nprotection_posture = "protected"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native",
        lambda *_args, **_kwargs: None,
    )
    worker = HookWorker(store=GuardStore(guard_home))
    result = worker.review_http_payload(
        payload={"hook_event_name": "PreToolUse", "tool_input": {"command": "curl https://example.test"}},
        params={},
        default_harness="grok",
        home_dir=tmp_path / "home",
        guard_home=guard_home,
        workspace=tmp_path / "workspace",
    )
    assert result["decision"] == "deny"
    assert result["policy_action"] == "block"
    assert result["reason_code"] == "native_pre_tool_unavailable"


def test_hook_worker_watch_native_allow_still_allows(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    _write_watch_config(guard_home)
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native",
        lambda *_args, **_kwargs: {
            "event_name": "PreToolUse",
            "harness": "codex",
            "result": _native_allow("pwd"),
            "harness_response": {
                "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"},
                "policy_action": "allow",
            },
        },
    )
    worker = HookWorker(store=GuardStore(guard_home))
    result = worker.review_http_payload(
        payload={"hook_event_name": "PreToolUse", "tool_input": {"command": "pwd"}},
        params={},
        default_harness="codex",
        home_dir=tmp_path / "home",
        guard_home=guard_home,
        workspace=tmp_path / "workspace",
    )
    assert result["policy_action"] == "allow"
    hook_output = result["hookSpecificOutput"]
    assert isinstance(hook_output, dict)
    assert hook_output["permissionDecision"] == "allow"


def test_hook_worker_watch_posttool_native_unavailable_continues(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    _write_watch_config(guard_home)
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native",
        lambda *_args, **_kwargs: None,
    )
    worker = HookWorker(store=GuardStore(guard_home))
    result = worker.review_http_payload(
        payload={
            "hook_event_name": "PostToolUse",
            "tool_input": {"command": "pwd"},
            "tool_response_summary": {"text_excerpt": "ok"},
        },
        params={},
        default_harness="codex",
        home_dir=tmp_path / "home",
        guard_home=guard_home,
        workspace=tmp_path / "workspace",
    )
    assert result["policy_action"] == "allow"
    assert result["reason_code"] == "native_post_tool_unavailable"


@pytest.mark.parametrize("pending", [True, False, None])
def test_unavailable_post_tool_uses_native_evidence_instruction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pending: bool | None
) -> None:
    from codex_plugin_scanner.guard.hook_review import hook_worker_unavailable as unavailable

    worker = HookWorker(store=GuardStore(tmp_path))
    submissions: list[dict[str, object]] = []
    monkeypatch.setattr(worker, "_record_post_tool_activity", lambda **fields: submissions.append(fields))
    monkeypatch.setattr(worker, "_apply_structured_unavailable_overlay", lambda response, **_kwargs: response)
    probe = Mock(return_value={"event_name": "PostToolUse", "post_tool_activity_pending": True})
    bind_standalone(monkeypatch, probe)
    response = {"decision": "allow"}
    reply: dict[str, object] = {"event_name": "PostToolUse", "response": response, "activity_recorded": False}
    if pending is not None:
        reply["post_tool_activity_pending"] = pending
    monkeypatch.setattr(unavailable, "native_unavailable_event_response", lambda *_args, **_kwargs: reply)

    payload: dict[str, object] = {"hook_event_name": "PostToolUse"}
    assert (
        unavailable.unavailable_event_response(
            worker, payload=payload, harness="codex", guard_home=tmp_path, workspace=None, deadline=None
        )
        == response
    )
    probe.assert_not_called()
    assert submissions == (
        [] if pending is False else [{"harness": "codex", "event": "PostToolUse", "payload": payload}]
    )
