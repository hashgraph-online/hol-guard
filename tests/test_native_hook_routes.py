"""Native harness projection and route-aware hook envelope transport."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.hook_review import hook_worker
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.native_hook_edge import review_raw_hook_native
from codex_plugin_scanner.guard.store import GuardStore
from tests.test_native_hook_edge import _advertise, _edge_result

# pyright: reportPrivateUsage=false

pytestmark = pytest.mark.usefixtures("approval_questionnaire_mode")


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
    guard_home = tmp_path / "guard-home"

    def resolve(_payload: object, *, values: list[str], **kwargs: object) -> dict[str, object] | None:
        assert values == ["pi", value]
        assert kwargs["guard_home"] == guard_home
        if projection is None:
            return {}
        return {
            "harness": projection["runtime_harness"] or kwargs["default"],
            "event": kwargs["event"],
            "call": "review",
            "claim": True,
        }

    monkeypatch.setattr(hook_worker, "native_worker_dispatch", resolve)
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


@pytest.mark.parametrize(
    ("case", "retries"),
    [("lost", 0), ("invalid", 0), ("legacy", 0), ("refused", 1), ("early", 1)],
)
def test_cli_question_resumes_only_before_settlement(tmp_path, monkeypatch, case, retries):
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_hook_direct as direct
    from codex_plugin_scanner.guard.cli import commands_hook_native_authority as authority

    features = ["hook-worker-route-v1", "post-tool-evidence-ack-v1"]
    if case != "legacy":
        features.append("hook-worker-continuation-v1")
    status = SimpleNamespace(identity=SimpleNamespace(sha256="a" * 64), capabilities=SimpleNamespace(features=features))
    monkeypatch.setattr(direct, "native_runtime_status", lambda **kw: status)
    monkeypatch.setattr(direct, "native_record_resident_success", lambda *args: None)
    monkeypatch.setattr(direct, "native_record_resident_failure", lambda *args, **kw: None)
    attempts = []

    def request(*, on_send, **kwargs):
        on_send()
        if case == "refused":
            direct.record_native_resident_client_failure_code("native_client_start_failed")
        if case == "invalid":
            return {"outcome": "answer", "edge": None}
        if case in ("legacy", "early"):
            return {"outcome": "defer", "worker_route": "claude_question"}
        return None

    monkeypatch.setattr(direct, "_resident_request", request)
    monkeypatch.setattr(direct, "native_hook_direct", lambda **kw: attempts.append(kw["lifecycle_only"]))
    monkeypatch.setattr(
        hook_worker, "native_worker_event_route", lambda *a, **kw: ("PostToolUse", "claude_question", None)
    )

    def review(self, **kw):
        return {"claim": kw["claim_saved_approval"], "uncertain": kw["post_tool_evidence"].uncertain}

    monkeypatch.setattr(HookWorker, "_review_native_edge", review)
    store = GuardStore(tmp_path)
    monkeypatch.setattr(authority, "ResidentEvidenceClient", lambda **kw: None)
    monkeypatch.setattr(authority, "HookWorker", lambda **kw: HookWorker(store=store, publish_native_policy=False))
    result = authority.try_native_hook_authority(
        payload={"event": "PostToolUse", "tool_name": "AskUserQuestion"},
        harness="claude-code",
        home_dir=tmp_path,
        guard_home=tmp_path,
        workspace=None,
        store=store,
        event_name="PostToolUse",
    )
    assert result == {"claim": False, "uncertain": case in ("lost", "invalid")}
    assert attempts == [True] * retries


@pytest.mark.parametrize("event", ["PostToolUse", None])
def test_question_continuation_does_not_replay_settlement_or_claim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, event: str | None
) -> None:
    from codex_plugin_scanner.guard import native_hook_direct as direct

    guard_home = tmp_path / "guard-home"
    calls = []
    monkeypatch.setattr(direct, "native_hook_direct", lambda **kwargs: calls.append(kwargs))
    monkeypatch.setattr(
        hook_worker, "native_worker_event_route", lambda *a, **kw: ("PostToolUse", "claude_question", None)
    )
    monkeypatch.setattr(HookWorker, "_review_native_edge", lambda _self, **kw: {"claim": kw["claim_saved_approval"]})
    worker = HookWorker(store=GuardStore(guard_home), publish_native_policy=False)
    try:
        result = worker.review_http_payload(
            payload={"hook_event_name": "PostToolUse", "tool_name": "AskUserQuestion"},
            params={},
            default_harness="claude-code",
            home_dir=tmp_path,
            guard_home=guard_home,
            workspace=None,
            event_name=event,
            worker_route="review_without_claim",
        )
    finally:
        worker.close()
    assert result == {"claim": False}
    assert calls == []


@pytest.mark.parametrize(
    "answer", [None, {"outcome": "defer"}, {"harness_response": {"decision": "allow"}}, {"harness_response": {}}]
)
def test_question_attempt_cannot_spend_a_grant_after_a_lost_reply(tmp_path, monkeypatch, answer):
    from codex_plugin_scanner.guard import native_hook_direct as direct

    calls = []

    def settle(**kwargs):
        calls.append(kwargs["lifecycle_only"])
        return answer

    monkeypatch.setattr(direct, "native_hook_direct", settle)
    monkeypatch.setattr(HookWorker, "_review_native_edge", lambda _self, **kw: {"claim": kw["claim_saved_approval"]})
    guard_home = tmp_path / "guard-home"
    worker = HookWorker(store=GuardStore(guard_home), publish_native_policy=False)
    try:
        result = worker.review_http_payload(
            payload={"event": "PostToolUse", "tool_name": "AskUserQuestion"},
            default_harness="claude-code",
            home_dir=tmp_path,
            guard_home=guard_home,
            workspace=None,
            event_name="PostToolUse",
            worker_route="claude_question",
        )
    finally:
        worker.close()
    assert calls == [True]
    assert result == ({} if answer == {"harness_response": {}} else {"claim": False})


@pytest.mark.parametrize("modern", [False, True])
def test_native_edge_transports_the_trusted_source_route(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, modern: bool
) -> None:
    features = ["native-hook-edge-envelope-v1"]
    if modern:
        features.append("native-hook-edge-source-route-v1")
    captured = _advertise(tmp_path, monkeypatch, *features)
    assert (
        review_raw_hook_native(
            payload={"hook_event_name": "PreToolUse", "tool_input": {"command": "pwd"}},
            harness="claude",
            event="PreToolUse",
            guard_home=tmp_path,
            home_dir=tmp_path,
            cwd=tmp_path,
            source_ref_external_allowed=False,
            source_route_harness=" OMP ",
            observe_mode=False,
            deadline=None,
            policy_snapshot={"generation": 1},
        )
        == _edge_result()
    )
    encoded = captured["payload"]
    assert isinstance(encoded, bytes)
    sent = json.loads(encoded)
    if modern:
        assert sent["source_route_harness"] == " OMP "
        assert "source_ref_external_allowed" not in sent["source"]
    else:
        assert "source_route_harness" not in sent
        assert sent["source"]["source_ref_external_allowed"] is True
