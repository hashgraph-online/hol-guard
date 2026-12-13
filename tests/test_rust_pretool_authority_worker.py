"""Tests for the worker and CLI Rust PreToolUse authority boundary."""

from __future__ import annotations

import argparse
import io
import json
from pathlib import Path
from typing import Any

import pytest

from codex_plugin_scanner.guard.cli import commands_hook
from codex_plugin_scanner.guard.config import GuardConfig
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.native_hook_edge import review_evidence_parts
from codex_plugin_scanner.guard.native_runtime import NativeRuntimeStatus
from codex_plugin_scanner.guard.store import GuardStore
from tests.native_review_evidence_support import with_review_evidence

pytestmark = pytest.mark.usefixtures("approval_questionnaire_mode")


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


def _native_generic_review(harness: str = "codex") -> dict[str, Any]:
    return {
        "schema": "guard-pre-tool-result.v1",
        "version": 1,
        "authority": "rust",
        "action": {
            "schema": "guard-pre-tool-action.v1",
            "version": 1,
            "harness": harness,
            "event": "PreToolUse",
            "action_type": "network",
            "operation": "request",
            "bounded": True,
            "sensitive_target": False,
        },
        "decision": "deny",
        "minimum_action": "review",
        "policy_action": "review",
        "reason_code": "native_network_review",
        "reason": "HOL Guard requires review before this network action can execute.",
        "explicitly_benign": False,
    }


def test_hook_worker_returns_native_allow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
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
    worker = HookWorker(store=GuardStore(tmp_path / "guard-home"))
    result = worker.review_http_payload(
        payload={"hook_event_name": "PreToolUse", "tool_input": {"command": "pwd"}},
        params={},
        default_harness="codex",
        home_dir=tmp_path / "home",
        guard_home=tmp_path / "guard-home",
        workspace=tmp_path / "workspace",
    )
    assert result["policy_action"] == "allow"
    hook_output = result["hookSpecificOutput"]
    assert isinstance(hook_output, dict)
    assert hook_output["permissionDecision"] == "allow"


_REVIEW_OBSERVATION = {"schema": "hol-guard.transition-hook-observation.v1", "request_id": "request"}


def test_hook_worker_native_review_does_not_escape_to_python_semantics(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    native_review = _native_generic_review()
    reviewed_harnesses: list[str] = []

    def review_with_resident_receipt(*_args: object, **kwargs: Any) -> dict[str, Any]:
        reviewed_harnesses.append(kwargs["harness"])
        edge = {
            "event_name": "PreToolUse",
            "harness": "codex",
            "result": native_review,
            "requires_approval": True,
            "recording_only_response": False,
            "containment_route": "none",
            "harness_response": {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                },
                "policy_action": "review",
            },
            "transition_hook_observation": {
                "operation_id": "op",
                "request_id": "request",
                "observation": _REVIEW_OBSERVATION,
            },
        }
        return with_review_evidence(edge, **kwargs)

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native",
        review_with_resident_receipt,
    )

    # The approval wait is offered only for a review the agent's retry can match.
    def evidence(review_evidence: Any) -> tuple[bool, str | None, str | None, str | None]:
        parts = review_evidence_parts(review_evidence)
        assert parts is not None
        valid, _binding, token, reason = parts
        return valid, f"native-review-v4:{'ab' * 32}:ask:review:review:r", token, reason

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_native_review_approval.review_evidence_parts",
        evidence,
    )
    store = GuardStore(tmp_path / "guard-home")
    store.upsert_runtime_state(
        session_id="native-review",
        daemon_host="127.0.0.1",
        daemon_port=4781,
        started_at="2026-09-05T00:00:00+00:00",
        last_heartbeat_at="2026-09-05T00:00:00+00:00",
    )
    worker = HookWorker(store=store)

    result = worker.review_http_payload(
        payload={"hook_event_name": "PreToolUse", "tool_input": {"url": "https://example.test"}},
        params={},
        default_harness="codex",
        home_dir=tmp_path / "home",
        guard_home=tmp_path / "guard-home",
        workspace=tmp_path / "workspace",
    )

    hook_output = result["hookSpecificOutput"]
    assert isinstance(hook_output, dict)
    assert hook_output["permissionDecision"] == "deny"
    assert result["policy_action"] == "review"
    assert isinstance(result.get("approval_request_id"), str)
    assert reviewed_harnesses == ["codex"]
    assert store.list_approval_requests(status="pending")
    # The paused review is the edge's decision, so it keeps the edge's receipt stamp.
    assert result["guard_transition_observation"] == _REVIEW_OBSERVATION


def test_full_cli_review_keeps_native_terminal_provenance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The shared test fixture intentionally disables native mode by default.
    # This regression exercises the production native terminal path explicitly.
    monkeypatch.setenv("HOL_GUARD_NATIVE", "force")
    guard_home = tmp_path / "guard-home"
    workspace = tmp_path / "workspace"
    home = tmp_path / "home"
    workspace.mkdir()
    home.mkdir()
    store = GuardStore(guard_home)
    config = GuardConfig(guard_home=guard_home, workspace=workspace, default_action="review")
    native_review = _native_block("git push")
    native_review["minimum_action"] = "review"
    native_review["policy_action"] = "review"
    reviewed_harnesses: list[str] = []

    def review_with_resident_receipt(*_args: object, **kwargs: Any) -> dict[str, Any]:
        reviewed_harnesses.append(kwargs["harness"])
        edge = {"event_name": "PreToolUse", "harness": "codex", "result": native_review}
        return with_review_evidence(edge, **kwargs)

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native",
        review_with_resident_receipt,
    )

    result = commands_hook._run_guard_hook_command(
        argparse.Namespace(
            artifact_id=None,
            artifact_name=None,
            event_file=None,
            harness="codex",
            json=True,
            policy_action=None,
            runtime_harness=None,
        ),
        guard_home=guard_home,
        workspace=workspace,
        context=HarnessContext(home, workspace, guard_home),
        store=store,
        config=config,
        input_text=json.dumps(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "git push"},
            }
        ),
        output_stream=io.StringIO(),
    )

    assert result == 0
    assert reviewed_harnesses == ["codex"]


@pytest.mark.parametrize(
    ("value", "projection", "expected_harness"),
    [
        (" cursor ", {"runtime_harness": "cursor"}, "cursor"),
        ("", {"runtime_harness": None}, "codex"),
        ("cursor", None, None),
    ],
)
def test_hook_worker_uses_native_library_harness_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    value: str,
    projection: dict[str, object] | None,
    expected_harness: str | None,
) -> None:
    from codex_plugin_scanner.guard.hook_review import hook_worker

    guard_home = tmp_path / "guard-home"

    def resolve(values: list[str], **kwargs: object) -> dict[str, object] | None:
        assert values == ["pi", value]
        assert kwargs["guard_home"] == guard_home
        return projection

    monkeypatch.setattr(hook_worker, "native_runtime_harness_values", resolve)
    monkeypatch.setattr(HookWorker, "_review_native_edge", lambda _self, **kwargs: {"harness": kwargs["harness"]})
    monkeypatch.setattr(hook_worker, "unavailable_event_response", lambda *_args, **_kwargs: {"harness": None})
    worker = HookWorker(store=GuardStore(guard_home), publish_native_policy=False)
    try:
        result = worker.review_http_payload(
            payload={},
            params={"runtime-harness": ["pi", value]},
            default_harness="codex",
            home_dir=tmp_path,
            guard_home=guard_home,
            workspace=None,
            event_name="PreToolUse",
            worker_route="hook_review",
        )
    finally:
        worker.close()
    assert result == {"harness": expected_harness}


def test_hook_worker_fails_closed_when_forced_native_is_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unexpected_review(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("an unprojected event must use the outage response")

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.native_worker_event_route",
        lambda *_args, **_kwargs: ("PreToolUse", None),
    )
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native",
        unexpected_review,
    )
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.native_runtime_status",
        lambda: NativeRuntimeStatus(
            mode="force",
            available=False,
            compatible=False,
            reason="missing",
        ),
    )
    worker = HookWorker(store=GuardStore(tmp_path / "guard-home"))
    result = worker.review_http_payload(
        payload={"hook_event_name": "PreToolUse", "tool_input": {"command": "git push"}},
        params={},
        default_harness="pi",
        home_dir=tmp_path / "home",
        guard_home=tmp_path / "guard-home",
        workspace=tmp_path / "workspace",
    )
    assert result["decision"] == "deny"
    assert result["reason_code"] == "native_pre_tool_unavailable"


def test_hook_worker_fails_closed_when_auto_pretool_native_is_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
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
    worker = HookWorker(store=GuardStore(tmp_path / "guard-home"))
    result = worker.review_http_payload(
        payload={"hook_event_name": "PreToolUse", "tool_input": {"command": "git push"}},
        params={},
        default_harness="pi",
        home_dir=tmp_path / "home",
        guard_home=tmp_path / "guard-home",
        workspace=tmp_path / "workspace",
    )
    assert result["decision"] == "deny"
    assert result["reason_code"] == "native_pre_tool_unavailable"


def test_hook_worker_denies_unreviewed_non_command_pretool_without_native_result(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native",
        lambda *_args, **_kwargs: None,
    )
    worker = HookWorker(store=GuardStore(tmp_path / "guard-home"))
    result = worker.review_http_payload(
        payload={"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "src/foo.ts"}},
        params={},
        default_harness="pi",
        home_dir=tmp_path / "home",
        guard_home=tmp_path / "guard-home",
        workspace=tmp_path / "workspace",
    )
    assert result["decision"] == "deny"
    assert result["reason_code"] == "native_pre_tool_unavailable"


def test_hook_worker_pauses_secret_read_without_native_result(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native",
        lambda *_args, **_kwargs: None,
    )
    worker = HookWorker(store=GuardStore(tmp_path / "guard-home"))
    result = worker.review_http_payload(
        payload={"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": ".env"}},
        params={},
        default_harness="pi",
        home_dir=tmp_path / "home",
        guard_home=tmp_path / "guard-home",
        workspace=tmp_path / "workspace",
    )
    assert result["decision"] == "deny"
    assert result["reason_code"] == "native_pre_tool_unavailable"


def test_hook_worker_routes_out_of_scope_events_to_native_fail_safe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native",
        lambda *_args, **_kwargs: None,
    )
    worker = HookWorker(store=GuardStore(tmp_path / "guard-home"))
    result = worker.review_http_payload(
        # Claude, Codex, Copilot, Devin and ZCode permission dialogs have
        # their own passthrough routes; other harnesses' permission events
        # still reach the native fail-safe.
        payload={"hook_event_name": "PermissionRequest", "tool_input": {"command": "pwd"}},
        params={},
        default_harness="kimi",
        home_dir=tmp_path / "home",
        guard_home=tmp_path / "guard-home",
        workspace=tmp_path / "workspace",
    )
    assert result["reason_code"] == "native_hook_event_unavailable"
    assert result["hookSpecificOutput"]["decision"]["behavior"] == "deny"
    grok_session = worker.review_http_payload(
        payload={"hookEventName": "session_start"},
        params={},
        default_harness="grok",
        home_dir=tmp_path / "home",
        guard_home=tmp_path / "guard-home",
        workspace=tmp_path / "workspace",
    )
    assert grok_session == {}


@pytest.mark.usefixtures("native_hook_force")
@pytest.mark.parametrize("native_unavailable", [False, True])
def test_hook_worker_leaves_copilot_permission_to_the_harness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_unavailable: bool
) -> None:
    monkeypatch.setattr("codex_plugin_scanner.guard.native_hook_direct.native_hook_direct", lambda **_kwargs: None)
    if native_unavailable:
        from codex_plugin_scanner.guard import native_hook_availability
        from codex_plugin_scanner.guard.hook_review import hook_worker_unavailable

        def no_native_reply(*_args: object, **_kwargs: object) -> None:
            return None

        monkeypatch.setattr(native_hook_availability, "_native_availability", no_native_reply)
        monkeypatch.setattr(hook_worker_unavailable, "native_unavailable_event_response", no_native_reply)
        monkeypatch.setattr(hook_worker_unavailable, "standalone_unavailable_event", no_native_reply)
    guard_home = tmp_path / "guard-home"
    worker = HookWorker(store=GuardStore(guard_home), publish_native_policy=False, start_native_policy=False)
    answer = worker.review_http_payload(
        payload={"hook_event_name": "copilotPermissionRequest"},
        default_harness="copilot",
        home_dir=tmp_path,
        guard_home=guard_home,
        workspace=None,
    )
    assert answer == {"hookSpecificOutput": {"hookEventName": "copilotPermissionRequest"}}


def test_hook_worker_leaves_permission_requests_to_the_harness_prompt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unexpected_review(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("passthrough permission requests must not reach the edge")

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native",
        unexpected_review,
    )
    worker = HookWorker(store=GuardStore(tmp_path / "guard-home"))
    cases = [
        (harness, event_name)
        for harness in ("codex", "copilot", "devin", "zcode")
        for event_name in ("PermissionRequest", "permission_request", "permissionRequestV2")
    ]
    for harness, event_name in cases:
        result = worker.review_http_payload(
            payload={"hook_event_name": event_name, "tool_name": "Bash", "tool_input": {"command": "pwd"}},
            params={},
            default_harness=harness,
            home_dir=tmp_path / "home",
            guard_home=tmp_path / "guard-home",
            workspace=tmp_path / "workspace",
        )
        # No decision: the harness shows its normal approval prompt.
        assert result == {"hookSpecificOutput": {"hookEventName": "PermissionRequest"}}


def test_hook_worker_uses_rust_for_permission_lifecycle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, object]] = []

    def native_lifecycle(**kwargs: object) -> dict[str, object]:
        calls.append(kwargs)
        return {"harness_response": {"hookSpecificOutput": {"hookEventName": "PermissionRequest"}}}

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_hook_direct.native_hook_direct",
        native_lifecycle,
    )

    def unexpected_edge(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("permission lifecycle reached the edge")

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native",
        unexpected_edge,
    )
    worker = HookWorker(store=GuardStore(tmp_path / "guard-home"))
    result = worker.review_http_payload(
        payload={"hook_event_name": "PermissionRequest", "tool_name": "Bash"},
        params={},
        default_harness="codex",
        home_dir=tmp_path / "home",
        guard_home=tmp_path / "guard-home",
        workspace=tmp_path / "workspace",
        event_name="PermissionRequest",
    )
    assert result == {"hookSpecificOutput": {"hookEventName": "PermissionRequest"}}
    assert calls and calls[0]["lifecycle_only"] is True
