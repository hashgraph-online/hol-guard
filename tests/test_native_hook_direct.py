import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard import native_execution
from codex_plugin_scanner.guard import native_hook_direct as direct
from codex_plugin_scanner.guard.resident_evidence_edge import PostToolEvidenceAttempt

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


@pytest.mark.parametrize(
    ("attempted", "failure_code", "uncertain"),
    [
        (False, None, False),
        (True, "native_client_start_failed", False),
        (True, "native_client_stream_failed", True),
        (True, None, True),
    ],
)
def test_lost_direct_post_tool_reply_keeps_fallback_review_but_avoids_evidence_replay(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, attempted: bool, failure_code: str | None, uncertain: bool
) -> None:
    monkeypatch.setattr(
        direct,
        "native_runtime_status",
        lambda **_kwargs: SimpleNamespace(
            identity=SimpleNamespace(sha256="a" * 64),
            capabilities=SimpleNamespace(features=["post-tool-evidence-ack-v1"]),
        ),
    )

    sends = []

    def request(*, on_send, **_kwargs):
        sends.append(True)
        if attempted:
            on_send()
        return None

    monkeypatch.setattr(direct, "_resident_request", request)
    monkeypatch.setattr(direct, "native_resident_client_failure_code", lambda: failure_code)
    seen: list[dict[str, object]] = []

    def review(**kwargs: object) -> dict[str, object]:
        seen.append(kwargs)
        return _EDGE

    worker = Mock(
        daemon_origin=False,
        activity_writer=SimpleNamespace(submit_hook_edge_evidence=lambda **_kwargs: True),
        _review_raw_hook_native=review,
    )
    evidence = PostToolEvidenceAttempt()
    for generation in (1, 2):
        assert direct.dispatch_native_review(
            worker,
            payload={"hook_event_name": "PostToolUse"},
            harness="codex",
            event_name="PostToolUse",
            default_harness="codex",
            home_dir=tmp_path,
            guard_home=tmp_path,
            workspace=tmp_path,
            deadline=None,
            policy_snapshot={"generation": generation},
            recording_only=False,
            defer_accepted_recording=False,
            claim_saved_approval=True,
            post_tool_evidence=evidence,
        ) == (_EDGE, False)
    assert len(sends) == (1 if uncertain else 2)
    assert len(seen) == 2
    for fallback in seen:
        assert fallback["record_receipt"] is not uncertain
        assert fallback["record_activity"] is not uncertain
    assert evidence.uncertain is uncertain


@pytest.mark.parametrize(
    ("harness", "payload", "accepted"),
    [
        ("codex", {}, False),
        ("codex", {"event": "prompt"}, False),
        ("cursor", {"event": "pre_tool_call", "cursor_route_probe": 1}, False),
        ("cursor", {"event": "pre_tool_call", "cursor_route_probe": True}, True),
        ("cursor", {"event": "PreToolUse", "cursor_source_hook_event": "beforeShellExecution"}, True),
        ("claude-code", {"event": "PostToolUse", "tool_name": " AskUserQuestion "}, True),
        ("claude-code", {"event": "PostToolUse", "tool_name": "Bash"}, False),
        ("claude-code", {"event": "Stop"}, True),
    ],
)
def test_direct_compact_replies_follow_native_routes(harness: str, payload: dict[str, object], accepted: bool) -> None:
    edge = {"harness_response": {}}
    assert direct._direct_answer(edge, harness, payload) == (edge if accepted else None)


@pytest.mark.parametrize("edge", [_EDGE, {**_EDGE, "event_name": "PostToolUse", "harness": "pi"}, _LIFECYCLE_EDGE])
def test_direct_foreign_reply_keeps_post_tool_writes_uncertain(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, edge: dict[str, object]
) -> None:
    status = SimpleNamespace(
        identity=SimpleNamespace(sha256="a" * 64),
        capabilities=SimpleNamespace(features=["post-tool-evidence-ack-v1"]),
    )
    monkeypatch.setattr(direct, "native_runtime_status", lambda **_kwargs: status)
    failure = Mock()
    monkeypatch.setattr(direct, "native_record_resident_failure", failure)

    def reply(*, on_send, **_kwargs):
        on_send()
        return {"outcome": "answer", "edge": edge}

    monkeypatch.setattr(direct, "_resident_request", reply)
    attempt = PostToolEvidenceAttempt()
    assert (
        direct.native_hook_direct(
            harness="codex",
            guard_home=tmp_path,
            payload={"eventName": "post_tool_call", "hook_event_name": "PreToolUse"},
            workspace=None,
            home_dir=None,
            deadline=None,
            post_tool_evidence=attempt,
        )
        is None
    )
    failure.assert_called_once()
    assert attempt.uncertain


def test_native_hook_direct_decodes_an_answer(monkeypatch, tmp_path: Path) -> None:
    calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        direct, "native_runtime_status", lambda **_kwargs: SimpleNamespace(identity=SimpleNamespace(sha256="a" * 64))
    )

    def resident(**kwargs: object) -> dict[str, object]:
        calls.append(kwargs)
        return {"schema": "guard-hook-direct-result.v1", "outcome": "answer", "edge": _EDGE}

    monkeypatch.setattr(direct, "_resident_request", resident)
    result = direct.native_hook_direct(
        harness="codex",
        guard_home=tmp_path,
        payload={"hook_event_name": "PreToolUse"},
        workspace=tmp_path,
        home_dir=tmp_path,
        deadline=None,
    )
    assert result == _EDGE
    assert calls[0]["operation"] == "hook_direct"
    assert calls[0]["required_feature"] == "hook-direct-v1"


def test_native_hook_direct_gates_deadline_field_on_resident_capability(monkeypatch, tmp_path: Path) -> None:
    calls: list[dict[str, object]] = []

    def resident(**kwargs: object) -> dict[str, object]:
        calls.append(kwargs)
        return {"schema": "guard-hook-direct-result.v1", "outcome": "defer", "reason": "review_queue"}

    monkeypatch.setattr(
        direct,
        "native_runtime_status",
        lambda **_kwargs: SimpleNamespace(
            identity=SimpleNamespace(sha256="a" * 64),
            capabilities=SimpleNamespace(features={"hook-direct-v1"}),
        ),
    )
    monkeypatch.setattr(direct, "_resident_request", resident)
    direct.native_hook_direct(
        harness="codex",
        guard_home=tmp_path,
        payload={"hook_event_name": "PreToolUse"},
        workspace=None,
        home_dir=None,
        deadline=None,
    )
    request = calls[0]["request"]
    assert isinstance(request, dict)
    assert "deadline_at_unix_micros" not in request


@pytest.mark.parametrize(
    ("left", "options", "sent"),
    [
        (None, {}, 0.75),
        (8.0, {}, 0.75),
        (None, {"answer_seconds": 2.5}, 2.5),
        (8.0, {"answer_seconds": 2.5}, 2.5),
        # The caller's own deadline still wins.
        (1.0, {"answer_seconds": 2.5}, 1.0),
    ],
)
def test_native_hook_direct_gives_the_resident_the_callers_share(
    monkeypatch, tmp_path: Path, left: float | None, options: dict[str, float], sent: float
) -> None:
    calls: list[dict[str, object]] = []
    monkeypatch.setattr(direct.time, "monotonic", lambda: 100.0)
    monkeypatch.setattr(
        direct,
        "native_runtime_status",
        lambda **_kwargs: SimpleNamespace(
            identity=SimpleNamespace(sha256="a" * 64),
            capabilities=SimpleNamespace(features={"hook-direct-v1"}),
        ),
    )
    monkeypatch.setattr(direct, "_resident_request", lambda **kwargs: calls.append(kwargs))
    direct.native_hook_direct(
        harness="codex",
        guard_home=tmp_path,
        payload={"hook_event_name": "PreToolUse"},
        workspace=None,
        home_dir=None,
        deadline=None if left is None else 100.0 + left,
        **options,
    )
    request = calls[0]["request"]
    assert isinstance(request, dict)
    assert calls[0]["timeout_seconds"] == pytest.approx(sent)
    assert request["deadline_budget_ms"] == int(sent * 1000)


@pytest.mark.parametrize(
    ("features", "via_daemon", "sent"),
    [
        ({"hook-direct-v1", "hook-direct-via-daemon-v1"}, True, True),
        ({"hook-direct-v1"}, True, False),
        ({"hook-direct-v1", "hook-direct-via-daemon-v1"}, False, False),
        ({"hook-direct-v1", "hook-worker-route-v1"}, False, False),
        ({"hook-direct-v1", "hook-worker-continuation-v1"}, False, False),
        ({"hook-direct-v1", "hook-worker-route-v1", "hook-worker-continuation-v1"}, False, False),
    ],
)
def test_native_hook_direct_marks_daemon_requests_only_when_resident_accepts(
    monkeypatch, tmp_path: Path, features: set[str], via_daemon: bool, sent: bool
) -> None:
    calls: list[dict[str, object]] = []

    def resident(**kwargs: object) -> dict[str, object]:
        calls.append(kwargs)
        return {"schema": "guard-hook-direct-result.v1", "outcome": "defer", "reason": "review_queue"}

    monkeypatch.setattr(
        direct,
        "native_runtime_status",
        lambda **_kwargs: SimpleNamespace(
            identity=SimpleNamespace(sha256="a" * 64),
            capabilities=SimpleNamespace(features=features),
        ),
    )
    monkeypatch.setattr(direct, "_resident_request", resident)
    direct.native_hook_direct(
        harness="codex",
        guard_home=tmp_path,
        payload={"hook_event_name": "PreToolUse"},
        workspace=None,
        home_dir=None,
        deadline=None,
        via_daemon=via_daemon,
    )
    request = calls[0]["request"]
    assert isinstance(request, dict)
    assert ("via_daemon" in request) is sent
    assert ("include_worker_route" in request) is ("hook-worker-route-v1" in features)
    assert ("include_worker_continuation" in request) is (
        {"hook-worker-route-v1", "hook-worker-continuation-v1"} <= features
    )


def test_native_hook_direct_preserves_defer(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        direct, "native_runtime_status", lambda **_kwargs: SimpleNamespace(identity=SimpleNamespace(sha256="a" * 64))
    )
    monkeypatch.setattr(
        direct,
        "_resident_request",
        lambda **_kwargs: {
            "schema": "guard-hook-direct-result.v1",
            "outcome": "defer",
            "reason": "review_queue",
        },
    )
    assert direct.native_hook_direct(
        harness="codex",
        guard_home=tmp_path,
        payload={},
        workspace=None,
        home_dir=None,
        deadline=None,
    ) == {"outcome": "defer", "reason": "review_queue"}


def test_native_hook_direct_decodes_lifecycle_answer(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        direct, "native_runtime_status", lambda **_kwargs: SimpleNamespace(identity=SimpleNamespace(sha256="a" * 64))
    )
    monkeypatch.setattr(
        direct,
        "_resident_request",
        lambda **_kwargs: {"schema": "guard-hook-direct-result.v1", "outcome": "answer", "edge": _LIFECYCLE_EDGE},
    )

    assert (
        direct.native_hook_direct(
            harness="claude-code",
            guard_home=tmp_path,
            payload={"hook_event_name": "PermissionRequest"},
            workspace=None,
            home_dir=None,
            deadline=None,
        )
        == _LIFECYCLE_EDGE
    )


def test_native_hook_direct_records_health_after_valid_answer(monkeypatch, tmp_path: Path) -> None:
    recorded: list[str] = []
    monkeypatch.setattr(
        direct, "native_runtime_status", lambda **_kwargs: SimpleNamespace(identity=SimpleNamespace(sha256="a" * 64))
    )
    monkeypatch.setattr(direct, "native_record_resident_success", lambda *_args: recorded.append("success"))
    monkeypatch.setattr(
        direct,
        "_resident_request",
        lambda **_kwargs: {
            "schema": "guard-hook-direct-result.v1",
            "outcome": "answer",
            "edge": _EDGE,
        },
    )

    assert (
        direct.native_hook_direct(
            harness="codex",
            guard_home=tmp_path,
            payload={},
            workspace=None,
            home_dir=None,
            deadline=None,
        )
        == _EDGE
    )
    assert recorded == ["success"]


def test_native_hook_direct_records_health_after_invalid_answer(monkeypatch, tmp_path: Path) -> None:
    recorded: list[str] = []
    monkeypatch.setattr(
        direct, "native_runtime_status", lambda **_kwargs: SimpleNamespace(identity=SimpleNamespace(sha256="a" * 64))
    )
    monkeypatch.setattr(direct, "native_record_resident_failure", lambda *_args, **_kwargs: recorded.append("failure"))
    monkeypatch.setattr(
        direct,
        "_resident_request",
        lambda **_kwargs: {
            "schema": "guard-hook-direct-result.v1",
            "outcome": "answer",
            "edge": {"malformed": True},
        },
    )

    assert (
        direct.native_hook_direct(
            harness="codex",
            guard_home=tmp_path,
            payload={},
            workspace=None,
            home_dir=None,
            deadline=None,
        )
        is None
    )
    assert recorded == ["failure"]


def test_native_hook_direct_rejects_malformed_review_edge_with_harness_response(monkeypatch, tmp_path: Path) -> None:
    recorded: list[str] = []
    monkeypatch.setattr(
        direct, "native_runtime_status", lambda **_kwargs: SimpleNamespace(identity=SimpleNamespace(sha256="a" * 64))
    )
    monkeypatch.setattr(direct, "native_record_resident_failure", lambda *_args, **_kwargs: recorded.append("failure"))
    monkeypatch.setattr(
        direct,
        "_resident_request",
        lambda **_kwargs: {
            "schema": "guard-hook-direct-result.v1",
            "outcome": "answer",
            "edge": {"schema": "guard-hook-edge-result.v2", "harness_response": {}},
        },
    )

    assert (
        direct.native_hook_direct(
            harness="codex",
            guard_home=tmp_path,
            payload={"hook_event_name": "PreToolUse"},
            workspace=None,
            home_dir=None,
            deadline=None,
        )
        is None
    )
    assert recorded == ["failure"]


@pytest.mark.parametrize(
    ("reply", "accepted"),
    [
        ({"outcome": "answer", "edge": _EDGE}, True),
        ({"outcome": "answer", "edge": []}, False),
        ({"outcome": "answer", "edge": _EDGE, "schema": "guard-hook-direct-result.v2"}, False),
        ({"outcome": "defer", "reason": None}, False),
        ({"outcome": "defer", "reason": "review_queue", "edge": {}}, False),
        ({"outcome": "defer", "reason": "review_queue", "worker_route": None}, False),
        ({"outcome": "defer", "reason": "review_queue", "worker_route": "claude_question"}, True),
        ({"outcome": "defer", "reason": "review_queue", "worker_route": "permission_passthrough"}, True),
        ({"outcome": "defer", "reason": "review_queue"}, True),
        ({"outcome": "defer", "reason": "review_queue", "worker_route": "hook_review"}, True),
        ({"outcome": "defer", "reason": "review_queue", "worker_route": "cursor_pretool"}, True),
        ({"outcome": "defer", "reason": "review_queue", "worker_route": "review_without_claim"}, True),
        ({"outcome": "defer", "reason": "review_queue", "worker_route": "unknown"}, False),
        ({"outcome": "defer", "reason": "review_queue", "worker_route": {}}, False),
        ({"outcome": "answer", "edge": _EDGE, "worker_route": "hook_review"}, False),
    ],
)
def test_resident_request_validates_the_direct_union(
    monkeypatch, tmp_path: Path, reply: dict[str, object], accepted: bool
) -> None:
    runtime = tmp_path / "runtime"
    runtime.write_bytes(b"runtime")
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=runtime, sha256="a" * 64),
        capabilities=SimpleNamespace(features=("resident-protocol-v2", "hook-direct-v1")),
    )
    document = {"schema": "guard-hook-direct-result.v1", **reply}
    monkeypatch.setattr(
        native_execution, "native_resident_client_request", lambda **_kwargs: json.dumps(document).encode()
    )

    result = native_execution._resident_request(
        operation="hook_direct",
        request={},
        guard_home=tmp_path,
        timeout_seconds=1.0,
        required_feature="hook-direct-v1",
        record_success=False,
        status=status,  # pyright: ignore[reportArgumentType]
    )

    assert result == (document if accepted else None)


@pytest.mark.parametrize("daemon_origin", [True, False])
def test_direct_route_marks_only_daemon_owned_workers(monkeypatch, tmp_path: Path, daemon_origin: bool) -> None:

    seen: list[object] = []

    def fake_direct(**kwargs: object) -> dict[str, object]:
        seen.append(kwargs["via_daemon"])
        return {"harness_response": {"decision": "allow"}}

    monkeypatch.setattr(direct, "native_hook_direct", fake_direct)
    worker = Mock(daemon_origin=daemon_origin)
    edge, direct_answer = direct.dispatch_native_review(
        worker,
        payload={"hook_event_name": "PreToolUse"},
        harness="codex",
        event_name="PreToolUse",
        default_harness="codex",
        home_dir=tmp_path,
        guard_home=tmp_path,
        workspace=None,
        deadline=None,
        policy_snapshot=None,
        recording_only=False,
        defer_accepted_recording=False,
        claim_saved_approval=True,
    )
    assert direct_answer is True
    assert edge == {"harness_response": {"decision": "allow"}}
    assert seen == [daemon_origin]
