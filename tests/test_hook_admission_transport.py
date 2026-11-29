"""The policy publisher hands facts to the native daemon's admission route."""

import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard.routes import hook_calls


@pytest.mark.parametrize("ready", [True, False])
def test_hook_prepare_reports_publisher_readiness(monkeypatch, tmp_path: Path, ready: bool) -> None:
    worker = SimpleNamespace(
        prepare_workspace_policy=Mock(return_value={"generation": 1} if ready else None),
        policy_snapshot_publisher=SimpleNamespace(
            last_error="native_client_timed_out",
            resident_failure_streak=lambda: 4,
        ),
        metrics=SimpleNamespace(record_route=Mock()),
    )
    monkeypatch.setattr(hook_calls, "_server", lambda *_args: SimpleNamespace(hook_worker=worker))
    workspace = tmp_path / "workspace"

    started = time.monotonic()
    result = hook_calls.hook_prepare(Mock(), {"workspace": str(workspace), "remaining_seconds": 2})
    worker.prepare_workspace_policy.assert_called_once()
    assert worker.prepare_workspace_policy.call_args.args == (workspace,)
    assert started + 2 <= worker.prepare_workspace_policy.call_args.kwargs["deadline"] <= time.monotonic() + 2

    if ready:
        assert result == {}
        worker.metrics.record_route.assert_not_called()
    else:
        assert result == {
            "fail_safe": {
                "reason": "HOL Guard could not prepare the native policy safely. "
                "This is usually temporary. Retry this action.",
                "reason_code": "native_policy_not_ready",
                "policy_failure": {"last_error": "native_client_timed_out", "resident_failure_streak": 4},
            }
        }
        worker.metrics.record_route.assert_called_once_with("native_fail_safe")


def test_hook_review_uses_the_resident_unavailable_renderer_on_worker_failure(
    monkeypatch, tmp_path: Path
) -> None:
    worker = SimpleNamespace(
        review_http_payload=Mock(side_effect=RuntimeError("worker failed")),
        metrics=SimpleNamespace(record_failure=Mock()),
    )
    server = SimpleNamespace(hook_worker=worker, home_dir=tmp_path / "home")
    store = SimpleNamespace(guard_home=tmp_path / "guard-home")
    monkeypatch.setattr(hook_calls, "_server", lambda *_args: server)
    rendered = {"continue": True, "reason_code": "native_hook_event_unavailable"}
    unavailable_calls: list[dict[str, object]] = []

    def unavailable_event_response(*_args: object, **kwargs: object) -> dict[str, object]:
        unavailable_calls.append(kwargs)
        return rendered

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker_unavailable.unavailable_event_response",
        unavailable_event_response,
    )

    result = hook_calls.hook_review(
        store,
        {
            "payload": {"hook_event_name": "PostToolUse"},
            "harness": "codex",
            "workspace": str(tmp_path / "workspace"),
            "remaining_seconds": 2,
        },
    )

    assert result == {"answer": rendered}
    assert unavailable_calls[0]["payload"] == {"hook_event_name": "PostToolUse"}
    assert unavailable_calls[0]["harness"] == "codex"
    assert unavailable_calls[0]["guard_home"] == tmp_path / "guard-home"
    assert unavailable_calls[0]["workspace"] == tmp_path / "workspace"
    worker.metrics.record_failure.assert_called_once_with(stage="server", exception_type="RuntimeError")


def test_hook_review_uses_runtime_harness_for_resident_unavailable_renderer(
    monkeypatch, tmp_path: Path
) -> None:
    worker = SimpleNamespace(
        review_http_payload=Mock(side_effect=RuntimeError("worker failed")),
        metrics=SimpleNamespace(record_failure=Mock()),
    )
    server = SimpleNamespace(hook_worker=worker, home_dir=tmp_path / "home")
    store = SimpleNamespace(guard_home=tmp_path / "guard-home")
    monkeypatch.setattr(hook_calls, "_server", lambda *_args: server)
    unavailable_event_response = Mock(return_value={"guard_permission_passthrough": True})
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker_unavailable.unavailable_event_response",
        unavailable_event_response,
    )

    result = hook_calls.hook_review(
        store,
        {
            "payload": {"hook_event_name": "PermissionRequest"},
            "harness": "cursor",
            "query": "runtime-harness=claude-code",
            "remaining_seconds": 2,
        },
    )

    assert result == {"answer": {"guard_permission_passthrough": True}}
    assert unavailable_event_response.call_args.kwargs["harness"] == "claude-code"


def test_hook_review_keeps_the_fixed_fail_safe_when_resident_unavailable_renderer_fails(
    monkeypatch, tmp_path: Path
) -> None:
    worker = SimpleNamespace(
        review_http_payload=Mock(side_effect=RuntimeError("worker failed")),
        metrics=SimpleNamespace(record_failure=Mock()),
    )
    monkeypatch.setattr(hook_calls, "_server", lambda *_args: SimpleNamespace(hook_worker=worker))
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.hook_review.hook_worker_unavailable.unavailable_event_response",
        Mock(side_effect=RuntimeError("renderer unavailable")),
    )

    result = hook_calls.hook_review(
        SimpleNamespace(guard_home=tmp_path / "guard-home"),
        {"payload": {}, "harness": "codex", "remaining_seconds": 1},
    )

    assert result == {
        "fail_safe": {
            "reason": "HOL Guard could not complete local hook review safely.",
            "reason_code": "daemon_worker_exception",
        }
    }
