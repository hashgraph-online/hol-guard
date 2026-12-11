"""The policy publisher hands facts to the native daemon's admission route."""

import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard.routes import hook_calls


def test_hook_readiness_returns_publisher_facts_to_the_native_edge(monkeypatch, tmp_path: Path) -> None:
    facts = {"workspace_preparation": {"acknowledged": True, "covered_by_ack": False, "overlay_pending": True}}
    worker = SimpleNamespace(
        prepare_workspace_policy=Mock(),
        workspace_readiness_facts=Mock(return_value=facts),
    )
    monkeypatch.setattr(hook_calls, "_server", lambda *_args: SimpleNamespace(hook_worker=worker))
    workspace = tmp_path / "workspace"
    result = hook_calls.hook_ready(
        Mock(),
        {"workspace": str(workspace), "workspace_preparation_version": 1, "readiness_proof_version": 1},
    )
    assert result == facts
    assert worker.workspace_readiness_facts.call_args.args == (workspace,)
    assert worker.workspace_readiness_facts.call_args.kwargs["include_proof"] is True
    worker.prepare_workspace_policy.assert_not_called()


@pytest.mark.parametrize("version", [{}, {"readiness_proof_version": 1}, {"readiness_proof_version": True}])
def test_hook_readiness_only_returns_a_publication_proof_to_the_negotiated_caller(
    monkeypatch, tmp_path: Path, version: dict[str, object]
) -> None:
    proof = {"generation": 1, "policy_digest": "a" * 64, "publication": "a" * 32}
    worker = SimpleNamespace(prepare_workspace_policy=Mock(return_value={"direct_lane_proof": proof}))
    monkeypatch.setattr(hook_calls, "_server", lambda *_args: SimpleNamespace(hook_worker=worker))
    workspace = tmp_path / "workspace"
    result = hook_calls.hook_ready(Mock(), {"workspace": str(workspace), **version})
    assert worker.prepare_workspace_policy.call_args.args == (workspace,)
    if type(version.get("readiness_proof_version")) is int:
        assert worker.prepare_workspace_policy.call_args.kwargs["for_readiness"] is True
        assert result == {"prepared": True, "direct_lane_proof": proof}
    else:
        assert "for_readiness" not in worker.prepare_workspace_policy.call_args.kwargs
        assert result == {"prepared": True}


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


def test_hook_review_uses_the_resident_unavailable_renderer_on_worker_failure(monkeypatch, tmp_path: Path) -> None:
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


@pytest.mark.parametrize(
    ("resolved", "runtime_harness"),
    [
        ({}, "claude-code"),
        ({"runtime_harness": "Claude_Code"}, "Claude_Code"),
        ({"runtime_harness": None}, None),
    ],
)
def test_hook_review_uses_the_same_runtime_harness_for_review_and_unavailable_renderer(
    monkeypatch, tmp_path: Path, resolved: dict[str, str | None], runtime_harness: str | None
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
    if resolved:
        monkeypatch.setattr(hook_calls, "parse_qs", Mock(side_effect=AssertionError("unexpected legacy query")))

    result = hook_calls.hook_review(
        store,
        {
            "payload": {"hook_event_name": "PermissionRequest"},
            "harness": "cursor",
            "query": "runtime-harness=claude-code",
            "remaining_seconds": 2,
            **resolved,
        },
    )

    assert result == {"answer": {"guard_permission_passthrough": True}}
    assert worker.review_http_payload.call_args.kwargs["default_harness"] == "cursor"
    assert worker.review_http_payload.call_args.kwargs["runtime_harness"] == runtime_harness
    assert unavailable_event_response.call_args.kwargs["harness"] == (runtime_harness or "cursor")


@pytest.mark.parametrize("invalid", ["", " Claude_Code ", False, {"name": "omp"}])
def test_hook_review_fails_closed_on_an_invalid_resolved_runtime_harness(monkeypatch, invalid: object) -> None:
    worker = SimpleNamespace(review_http_payload=Mock())
    monkeypatch.setattr(hook_calls, "_server", lambda *_args: SimpleNamespace(hook_worker=worker))
    monkeypatch.setattr(hook_calls, "parse_qs", Mock(side_effect=AssertionError("unexpected legacy query")))

    result = hook_calls.hook_review(
        Mock(),
        {"harness": "cursor", "query": "runtime-harness=claude-code", "runtime_harness": invalid},
    )

    assert result == {
        "fail_safe": {
            "reason": "HOL Guard could not complete local hook review safely.",
            "reason_code": "daemon_worker_exception",
        }
    }
    worker.review_http_payload.assert_not_called()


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
