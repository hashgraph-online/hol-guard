"""The policy publisher hands facts to the native daemon's admission route."""

import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard.native_policy_publisher_transitions import publisher_transitions
from codex_plugin_scanner.guard.native_policy_snapshot_publisher import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.native_policy_snapshot_workspace_readiness import _MonitoredReadiness
from codex_plugin_scanner.guard.routes import hook_calls
from codex_plugin_scanner.guard.store import GuardStore

from .test_native_policy_workspace_pending_readiness import _covered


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


@pytest.mark.parametrize("action", ["begin", "wait", "retry"])
def test_hook_readiness_runs_one_step_requested_by_the_native_edge(monkeypatch, tmp_path: Path, action: str) -> None:
    workspace = tmp_path / "workspace"
    proof = {"generation": 1, "policy_digest": "a" * 64, "publication": "b" * 32}
    publisher = SimpleNamespace(
        register_workspace=Mock(),
        start=Mock(),
        nudge_retry=Mock(),
        wait_until_ready=Mock(return_value=False),
        workspace_policy_pending=Mock(return_value=True),
        workspace_admissible_without_overlay=Mock(return_value=False),
        current_workspace_readiness_binding=Mock(return_value={"direct_lane_proof": proof}),
        last_error="native_policy_snapshot_resident_changed",
        resident_failure_streak=lambda: 2,
        failing_ms=lambda: 90_000,
    )
    worker = SimpleNamespace(
        _publish_native_policy=True,
        policy_snapshot_publisher=publisher,
        prepare_workspace_policy=Mock(),
        workspace_readiness_facts=Mock(),
    )
    monkeypatch.setattr(hook_calls, "_server", lambda *_args: SimpleNamespace(hook_worker=worker))
    monkeypatch.setattr(hook_calls.time, "monotonic", lambda: 100.0)
    step = {"action": action} if action == "begin" else {"action": action, "wait_ms": 500}
    deadline = hook_calls.LIBRARY_CALL_DEADLINE.set(100.3)
    try:
        result = hook_calls.hook_ready(
            Mock(),
            {
                "workspace": str(workspace),
                "workspace_preparation_version": 2,
                "readiness_proof_version": 1,
                "workspace_convergence": step,
            },
        )
    finally:
        hook_calls.LIBRARY_CALL_DEADLINE.reset(deadline)
    assert result["workspace_preparation"] == {
        "acknowledged": True,
        "covered_by_ack": False,
        "overlay_pending": True,
    }
    assert result["direct_lane_proof"] == proof
    assert result["workspace_convergence"]["last_error"] == "native_policy_snapshot_resident_changed"
    assert result["workspace_convergence"]["resident_failure_streak"] == 2
    # Beside the convergence facts: a daemon of a previous version refuses
    # fields it does not know inside them.
    assert result["policy_failing_ms"] == 90_000
    assert "policy_failing_ms" not in result["workspace_convergence"]
    publisher.register_workspace.assert_called_once_with(workspace, deadline=100.3)
    publisher.start.assert_called_once_with()
    assert publisher.nudge_retry.call_count == (0 if action == "wait" else 1)
    if action == "begin":
        publisher.wait_until_ready.assert_not_called()
    else:
        publisher.wait_until_ready.assert_called_once_with(100.3, workspace=workspace)
    worker.prepare_workspace_policy.assert_not_called()
    worker.workspace_readiness_facts.assert_not_called()


def test_expired_native_readiness_does_not_start_publication(monkeypatch, tmp_path: Path) -> None:
    publisher = Mock()
    worker = SimpleNamespace(_publish_native_policy=True, policy_snapshot_publisher=publisher)
    monkeypatch.setattr(hook_calls, "_server", lambda *_args: SimpleNamespace(hook_worker=worker))
    monkeypatch.setattr(hook_calls.time, "monotonic", lambda: 100.0)
    deadline = hook_calls.LIBRARY_CALL_DEADLINE.set(99.0)
    try:
        result = hook_calls.hook_ready(
            Mock(),
            {
                "workspace": str(tmp_path / "workspace"),
                "workspace_preparation_version": 2,
                "workspace_convergence": {"action": "begin"},
            },
        )
    finally:
        hook_calls.LIBRARY_CALL_DEADLINE.reset(deadline)
    assert result == {}
    assert publisher.mock_calls == []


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


@pytest.mark.parametrize(("streak", "expected"), [(True, 0), (-1, 0), (1_000_001, 1_000_000)])
def test_publication_failure_limits_are_shared_between_observation_and_refusal(streak, expected) -> None:
    from codex_plugin_scanner.guard.hook_review.hook_worker_readiness import publication_failure

    publisher = SimpleNamespace(last_error="x" * 129, resident_failure_streak=lambda: streak)
    for phase, error in (("observation", "native_workspace_publication_error"), ("refusal", None)):
        assert publication_failure(publisher, phase) == {"last_error": error, "resident_failure_streak": expected}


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


def test_versioned_hook_prepare_observes_the_home_and_records_only_the_final_refusal(monkeypatch) -> None:
    publisher = SimpleNamespace(
        register_workspace=Mock(),
        start=Mock(),
        wait_until_ready=Mock(return_value=False),
        nudge_retry=Mock(),
        current_snapshot_binding=Mock(return_value=None),
        last_error="native_client_timed_out",
        resident_failure_streak=lambda: 4,
    )
    worker = SimpleNamespace(
        _publish_native_policy=True,
        prepare_workspace_policy=Mock(return_value=None),
        policy_snapshot_publisher=publisher,
        metrics=SimpleNamespace(record_route=Mock()),
    )
    monkeypatch.setattr(hook_calls, "_server", lambda *_args: SimpleNamespace(hook_worker=worker))
    args = {"workspace": None, "remaining_seconds": 2, "workspace_preparation_version": 2}

    expired = hook_calls.hook_prepare(
        Mock(), {**args, "remaining_seconds": 0, "workspace_convergence": {"action": "begin"}}
    )
    assert expired["workspace_preparation"]["acknowledged"] is False
    assert expired["workspace_convergence"]["remaining_ms"] == 0
    publisher.start.assert_not_called()

    begin = hook_calls.hook_prepare(Mock(), {**args, "workspace_convergence": {"action": "begin"}})
    assert begin["workspace_preparation"] == {"acknowledged": False, "covered_by_ack": False, "overlay_pending": False}
    assert begin["workspace_convergence"]["last_error"] == "native_client_timed_out"
    publisher.nudge_retry.assert_called_once()
    assert publisher.register_workspace.call_args.args == (None,)
    publisher.wait_until_ready.assert_not_called()
    worker.metrics.record_route.assert_not_called()

    started = time.monotonic()
    _ = hook_calls.hook_prepare(Mock(), {**args, "workspace_convergence": {"action": "retry", "wait_ms": 75}})
    assert publisher.nudge_retry.call_count == 2
    assert started < publisher.wait_until_ready.call_args.args[0] <= time.monotonic() + 0.075
    result = hook_calls.hook_prepare(
        Mock(), {**args, "remaining_seconds": 0, "workspace_convergence": {"action": "refuse"}}
    )
    worker.prepare_workspace_policy.assert_not_called()
    worker.metrics.record_route.assert_called_once_with("native_fail_safe")
    assert result == hook_calls.hook_prepare(Mock(), {"workspace": None, "remaining_seconds": 0})
    worker.prepare_workspace_policy.assert_called_once()


def test_hook_prepare_reads_existing_workspace_coverage_in_grace(monkeypatch, tmp_path: Path) -> None:
    # This fixture seeds an already deferred workspace without running registration.
    assert publisher_transitions() is not None
    store = GuardStore(tmp_path / "guard-home")
    publisher = NativePolicySnapshotPublisher(store=store)
    worker = SimpleNamespace(_publish_native_policy=True, policy_snapshot_publisher=publisher)
    monkeypatch.setattr(hook_calls, "_server", lambda *_args: SimpleNamespace(hook_worker=worker))
    start = Mock()
    register = Mock()
    nudge = Mock()
    monkeypatch.setattr(publisher, "start", start)
    monkeypatch.setattr(publisher, "register_workspace", register)
    monkeypatch.setattr(publisher, "nudge_retry", nudge)
    settled = tmp_path / "settled"
    deferred = tmp_path / "deferred"
    pending = tmp_path / "pending"
    unknown = tmp_path / "unknown"
    with publisher._condition:
        publisher._acked = True
        publisher._snapshot = {"generation": 1}
        publisher._workspace_paths.update({settled, deferred, pending})
        publisher._pending_workspace_paths.update({deferred, pending})
        publisher._deferred_workspace_paths.add(deferred)
        publisher._deferred_workspace_readiness[deferred] = _MonitoredReadiness(_covered(deferred))
        publisher._input_fingerprint = publisher._current_input_fingerprint()
    args = {"remaining_seconds": 0, "workspace_preparation_version": 2, "workspace_convergence": {"action": "begin"}}
    cases = ((None, True), (settled, True), (deferred, True), (pending, False), (unknown, False))
    try:
        for workspace, expected in cases:
            result = hook_calls.hook_prepare(
                store,
                {**args, "workspace": str(workspace) if workspace is not None else None},
            )
            assert result["workspace_preparation"]["acknowledged"] is expected
            assert result["workspace_convergence"]["remaining_ms"] == 0
        with publisher._condition:
            publisher._acked = False
        revoked = hook_calls.hook_prepare(store, {**args, "workspace": str(settled)})
        assert revoked["workspace_preparation"]["acknowledged"] is False
        start.assert_not_called()
        register.assert_not_called()
        nudge.assert_not_called()
    finally:
        publisher.close()


@pytest.mark.parametrize("phase", ["before_send", "lost", "recorded", "direct", "submitted"])
def test_worker_exception_shares_the_original_activity_attempt(monkeypatch, tmp_path: Path, phase: str) -> None:
    from codex_plugin_scanner.guard.hook_review import hook_worker_unavailable as outage
    from codex_plugin_scanner.guard.resident_evidence_edge import PostToolEvidenceAttempt

    worker = Mock()
    server = SimpleNamespace(hook_worker=worker, home_dir=tmp_path)
    monkeypatch.setattr(hook_calls, "_server", lambda *_args: server)
    reply = {"event_name": "PostToolUse", "response": {}, "structured_outage_response": {}, "structured_outage": {}}
    monkeypatch.setattr(outage, "native_unavailable_event_response", Mock(return_value=reply))

    def fail(*, post_tool_evidence: PostToolEvidenceAttempt, **kwargs: object) -> None:
        if phase == "lost":
            post_tool_evidence.mark_uncertain()
        elif phase == "submitted":
            outage.unavailable_event_response(
                worker,
                payload={"event": "PostToolUse"},
                harness="pi",
                guard_home=tmp_path,
                workspace=None,
                deadline=None,
                post_tool_evidence=post_tool_evidence,
            )
        else:
            post_tool_evidence.observe_edge(phase == "direct", phase == "recorded")
        raise RuntimeError("worker failed")

    worker.review_http_payload.side_effect = fail
    result = hook_calls.hook_review(
        Mock(guard_home=tmp_path),
        {"harness": "pi", "payload": {"event": "afterShellExecution"}, "remaining_seconds": 2},
    )
    assert result == {"answer": {}}
    assert worker._record_post_tool_activity.call_count == int(phase in {"before_send", "submitted"})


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
    projection = Mock(return_value={"runtime_harness": "claude-code"})
    monkeypatch.setattr(hook_calls, "native_runtime_harness_query", projection)

    result = hook_calls.hook_review(
        store,
        {
            "payload": {"hook_event_name": "PermissionRequest", "workspace_policy_observed": True},
            "harness": "cursor",
            "query": "runtime-harness=claude-code",
            "remaining_seconds": 2,
            **resolved,
        },
    )

    assert result == {"answer": {"guard_permission_passthrough": True}}
    assert worker.review_http_payload.call_args.kwargs["default_harness"] == "cursor"
    assert worker.review_http_payload.call_args.kwargs["runtime_harness"] == runtime_harness
    assert worker.review_http_payload.call_args.kwargs["workspace_policy_observed"] is False
    assert unavailable_event_response.call_args.kwargs["harness"] == (runtime_harness or "cursor")
    if resolved:
        projection.assert_not_called()
    else:
        assert projection.call_args.args == ("runtime-harness=claude-code",)
        assert projection.call_args.kwargs["guard_home"] == store.guard_home


@pytest.mark.parametrize("invalid", ["", " Claude_Code ", False, {"name": "omp"}])
def test_hook_review_fails_closed_on_an_invalid_resolved_runtime_harness(monkeypatch, invalid: object) -> None:
    worker = SimpleNamespace(review_http_payload=Mock())
    monkeypatch.setattr(hook_calls, "_server", lambda *_args: SimpleNamespace(hook_worker=worker))
    projection = Mock()
    monkeypatch.setattr(hook_calls, "native_runtime_harness_query", projection)

    result = hook_calls.hook_review(
        Mock(),
        {"harness": "cursor", "query": "runtime-harness=claude-code", "runtime_harness": invalid},
    )
    projection.assert_not_called()

    assert result == {
        "fail_safe": {
            "reason": "HOL Guard could not complete local hook review safely.",
            "reason_code": "daemon_worker_exception",
        }
    }
    worker.review_http_payload.assert_not_called()


@pytest.mark.parametrize("answer", [None, {}, {"runtime_harness": False}])
def test_hook_review_refuses_unresolved_legacy_runtime_harness(monkeypatch, tmp_path: Path, answer: object) -> None:
    worker = SimpleNamespace(review_http_payload=Mock())
    monkeypatch.setattr(hook_calls, "_server", lambda *_args: SimpleNamespace(hook_worker=worker))
    monkeypatch.setattr(hook_calls, "native_runtime_harness_query", Mock(return_value=answer))

    result = hook_calls.hook_review(
        SimpleNamespace(guard_home=tmp_path),
        {"harness": "cursor", "query": "runtime-harness=claude-code", "remaining_seconds": 2},
    )

    assert result["fail_safe"]["reason_code"] == "daemon_worker_exception"
    worker.review_http_payload.assert_not_called()


def test_review_worker_failure_marker_requires_daemon_negotiation(monkeypatch) -> None:
    worker = SimpleNamespace(review_http_payload=Mock())
    monkeypatch.setattr(hook_calls, "_server", lambda *_args: SimpleNamespace(hook_worker=worker))
    args = {"runtime_harness": False, "payload": {"accept_worker_failure": True}}
    assert hook_calls.hook_review(Mock(), args)["fail_safe"]["reason_code"] == "daemon_worker_exception"
    assert hook_calls.hook_review(Mock(), {**args, "accept_worker_failure": True}) == {"worker_failed": True}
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
