from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.native_hook_edge import review_raw_hook_native
from codex_plugin_scanner.guard.native_runtime import (
    NativeRuntimeCapabilities,
    NativeRuntimeIdentity,
    NativeRuntimeStatus,
)
from tests.hook_transport_support import inspect_edge
from tests.test_native_hook_edge import _advertise, _edge_result


@pytest.mark.parametrize("ready", [False, True])
def test_pre_tool_call_requires_extension_rule_support(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ready: bool
) -> None:
    features = ["edge-local-cli-rule-v1", "edge-local-cli-rule-stamp-v1"] if ready else []
    captured = _advertise(tmp_path, monkeypatch, *features)
    reply = review_raw_hook_native(
        payload={"hook_event_name": "pre_tool_call"},
        harness="claude",
        event="pre_tool_call",
        guard_home=tmp_path,
        home_dir=tmp_path,
        cwd=tmp_path,
        source_ref_external_allowed=False,
        observe_mode=False,
        deadline=None,
        policy_snapshot={"generation": 1},
        local_cli_rules={},
    )
    if not ready:
        assert reply is None and not captured
        return
    assert reply == _edge_result()
    encoded = captured["payload"]
    assert isinstance(encoded, bytes)
    assert json.loads(encoded)["local_cli_rules"] == {}


def _sent_envelope(
    tmp_path: Path,
    captured: dict[str, object],
    *,
    observe_local_cli: bool = False,
    record_receipt: bool = False,
    record_pre_tool_activity: bool = False,
) -> dict[str, object]:
    assert (
        review_raw_hook_native(
            payload={"hook_event_name": "PreToolUse", "tool_input": {"command": "pwd"}},
            harness="claude",
            event="PreToolUse",
            guard_home=tmp_path,
            home_dir=tmp_path,
            cwd=tmp_path,
            source_ref_external_allowed=False,
            observe_mode=False,
            deadline=None,
            policy_snapshot={"generation": 1},
            observe_local_cli=observe_local_cli,
            record_receipt=record_receipt,
            record_pre_tool_activity=record_pre_tool_activity,
        )
        == _edge_result()
    )
    encoded = captured["payload"]
    assert isinstance(encoded, bytes)
    return json.loads(encoded)


@pytest.mark.parametrize("option", ["observe_local_cli", "record_receipt"])
@pytest.mark.parametrize("asked", [True, False])
def test_the_envelope_asks_for_an_edge_option_only_when_the_caller_does(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    option: str,
    asked: bool,
) -> None:
    captured = _advertise(tmp_path, monkeypatch)
    sent = _sent_envelope(tmp_path, captured, **{option: asked})
    assert sent.get(option) is (asked or None)


@pytest.mark.parametrize(
    ("record_receipt", "record_pre_tool_activity"),
    [(False, False), (True, False), (False, True), (True, True)],
)
def test_the_envelope_can_request_pre_tool_activity_without_a_receipt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    record_receipt: bool,
    record_pre_tool_activity: bool,
) -> None:
    captured = _advertise(tmp_path, monkeypatch)
    sent = _sent_envelope(
        tmp_path,
        captured,
        record_receipt=record_receipt,
        record_pre_tool_activity=record_pre_tool_activity,
    )
    assert sent.get("record_activity") is (record_receipt or None)
    assert sent.get("record_pre_tool_activity") is (record_receipt or record_pre_tool_activity or None)


def test_completed_watch_handoff_needs_no_helper(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard.mdm import runtime_request
    from tests.test_native_hook_legacy_handoff_deadline import settle_edge

    monkeypatch.setattr(runtime_request, "runtime_answer", lambda *_a, **_kw: pytest.fail("unexpected helper"))
    assert settle_edge({"recording_only_response": True}, recording=True) == ([], "rendered")


@pytest.mark.parametrize("with_queue", [False, True])
def test_worker_handoff_is_client_only_and_required_when_negotiated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, with_queue: bool
) -> None:
    features = ["native-hook-edge-envelope-v1", "native-hook-edge-handoff-v1"]
    projected = {**_edge_result(), "worker_handoff": "exact_then_outage"}
    if with_queue:
        features.append("native-hook-queue-delivery-v1")
        projected["worker_handoff"] = "approval"
        projected["queue_delivery"] = {"harness": "claude-code", "channel": "notice", "notice_reserve_ms": 1000}
        assert inspect_edge(projected, worker_handoff=True) is None
    _advertise(tmp_path, monkeypatch, *features)

    def client(**kwargs: object) -> bytes:
        wire = kwargs["payload"]
        assert isinstance(wire, bytes)
        assert wire.startswith(b'{"schema":"guard-hook-edge-client.v1","worker_handoff":true,')
        assert ("queue_delivery" in json.loads(wire)) is with_queue
        return json.dumps(projected).encode()

    monkeypatch.setattr("codex_plugin_scanner.guard.native_hook_edge.native_resident_client_request", client)
    assert (
        review_raw_hook_native(
            payload={"hook_event_name": "PreToolUse"},
            harness="claude-code",
            event="PreToolUse",
            guard_home=tmp_path,
            home_dir=tmp_path,
            cwd=None,
            source_ref_external_allowed=False,
            observe_mode=False,
            deadline=None,
            policy_snapshot={"generation": 1},
            containment_sink=True,
        )
        == projected
    )
    assert inspect_edge(projected) is None
    assert inspect_edge(_edge_result(), worker_handoff=True) is None
    assert inspect_edge({**projected, "worker_handoff": "unknown"}, worker_handoff=True) is None


def test_queue_delivery_binds_the_channel_without_a_second_process(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard.mdm import runtime_request
    from codex_plugin_scanner.guard.native_hook_adapter import _CLIENT
    from codex_plugin_scanner.guard.native_stdio import driver_exchange

    def queue_delivery(harness, stamp, deadline):
        request: dict[str, object] = {"delivery": {"harness": harness, "stamp": stamp, "expired": False}}
        reply = driver_exchange(
            _CLIENT, deadline if deadline is not None else time.monotonic() + 5, request, lambda _: None
        )
        return reply.get("channel") if reply else None

    stamp = {"harness": "codex", "channel": "live_wait", "notice_reserve_ms": 750}
    monkeypatch.setattr(runtime_request, "runtime_answer", lambda *_a, **_kw: pytest.fail("unexpected helper"))
    assert queue_delivery("codex", None, time.monotonic()) is None
    assert queue_delivery("claude-code", stamp, None) is None
    assert queue_delivery("codex", {**stamp, "notice_reserve_ms": True}, None) is None
    assert queue_delivery("codex", {**stamp, "channel": "notice"}, None) is None
    assert queue_delivery("pi", {**stamp, "harness": "pi"}, None) is None
    assert queue_delivery("codex", {**stamp, "notice_reserve_ms": 60001}, None) is None
    assert queue_delivery("codex", {**stamp, "notice_reserve_ms": 60000}, None) == {
        "harness": "codex",
        "channel": "live_wait",
        "notice_reserve_ms": 60000,
    }
    assert queue_delivery("codex", stamp, None) == {
        "harness": "codex",
        "channel": "live_wait",
        "notice_reserve_ms": 750,
    }
    assert queue_delivery("codex", None, None) == {
        "harness": "codex",
        "channel": "live_wait",
        "notice_reserve_ms": 1000,
    }
    assert queue_delivery(" Claude_Code ", None, None) == {
        "harness": " Claude_Code ",
        "channel": "notice",
        "notice_reserve_ms": 1000,
    }
    assert queue_delivery("pi", None, None) == {"harness": "pi", "channel": "ordinary", "notice_reserve_ms": 1000}


def test_current_resident_derives_policy_generation_and_receipt_activity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured = _advertise(tmp_path, monkeypatch, "native-hook-edge-envelope-v1")
    sent = _sent_envelope(tmp_path, captured, record_receipt=True)

    assert sent["schema"] == "guard-hook-edge-client.v1"
    assert sent["policy_snapshot"] == {"generation": 1, "policy_digest": None, "runtime_identity": None}
    assert sent["record_receipt"] is True
    assert not {"policy_generation", "record_activity", "record_pre_tool_activity"} & sent.keys()


@pytest.mark.parametrize("foreign", [False, True])
@pytest.mark.parametrize("modern", [False, True])
def test_lost_post_tool_edge_reply_only_marks_a_capable_attempt_uncertain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, modern: bool, foreign: bool
) -> None:
    from codex_plugin_scanner.guard.resident_evidence_edge import PostToolEvidenceAttempt

    features = ["native-hook-edge-envelope-v1", "edge-activity-record-v1"]
    if modern:
        features.append("post-tool-evidence-ack-v1")
    _advertise(tmp_path, monkeypatch, *features)
    seen: list[dict[str, object]] = []

    def lose_reply(**kwargs: object) -> bytes | None:
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        seen.append(json.loads(payload))
        return json.dumps(_edge_result()).encode() if foreign else None

    monkeypatch.setattr("codex_plugin_scanner.guard.native_hook_edge.native_resident_client_request", lose_reply)
    evidence = PostToolEvidenceAttempt()
    assert (
        review_raw_hook_native(
            payload={"hook_event_name": "PostToolUse"},
            harness="claude",
            event="PostToolUse",
            guard_home=tmp_path,
            home_dir=tmp_path,
            cwd=tmp_path,
            source_ref_external_allowed=False,
            observe_mode=False,
            deadline=None,
            policy_snapshot={"generation": 1},
            record_activity=True,
            post_tool_evidence=evidence,
        )
        is None
    )
    (request,) = seen
    assert request.get("post_tool_evidence_ack") is (True if modern else None)
    assert evidence.uncertain is modern


@pytest.mark.parametrize(
    ("features", "resident_called"),
    (
        (("resident-protocol-v2",), False),
        (("resident-protocol-v2", "edge-self-check-v1"), True),
    ),
)
def test_post_tool_review_only_trusts_a_resident_that_checks_its_own_answer(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    features: tuple[str, ...],
    resident_called: bool,
) -> None:
    from ci.native_runtime import post_tool_review
    from ci.native_runtime.post_tool_review import HookReviewRequest
    from codex_plugin_scanner.guard import native_runtime

    runtime = tmp_path / "hol-guard-runtime"
    runtime.write_bytes(b"runtime")
    identity = NativeRuntimeIdentity(
        path=runtime,
        size=runtime.stat().st_size,
        mtime_ns=runtime.stat().st_mtime_ns,
        sha256="a" * 64,
    )
    capabilities = NativeRuntimeCapabilities(
        protocol_version=1,
        runtime_version="test",
        rule_digest="b" * 64,
        build_sha="c" * 40,
        target="test",
        features=features,
    )
    monkeypatch.setattr(
        native_runtime,
        "native_runtime_status",
        lambda: NativeRuntimeStatus(
            mode="auto",
            available=True,
            compatible=True,
            reason="ready",
            identity=identity,
            capabilities=capabilities,
        ),
    )
    calls: list[object] = []

    def fake_client(**kwargs: object) -> None:
        calls.append(kwargs)
        return None

    monkeypatch.setattr(post_tool_review, "native_resident_client_request", fake_client)
    request = HookReviewRequest(
        harness="claude",
        event_name="PostToolUse",
        payload={"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "pwd"}},
        payload_kind="inline",
        config_path=None,
        cwd=tmp_path,
        home_dir=tmp_path,
        guard_home=tmp_path,
        source_scope="workspace",
    )

    result = post_tool_review.review_post_tool_native(request, observe_mode=False, policy_snapshot={"generation": 1})

    assert result is None
    assert bool(calls) is resident_called


def test_expired_old_edge_handoff_preserves_only_stamped_watch_response(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard.mdm import runtime_request
    from tests.test_native_hook_legacy_handoff_deadline import settle_edge

    def unexpected(*args, **kwargs):
        pytest.fail("an expired edge must not be dispatched again")

    monkeypatch.setattr(runtime_request, "runtime_answer", unexpected)
    from codex_plugin_scanner.guard.native_hook_availability import offline_availability

    invalid = offline_availability()["pre_tool"]["outages"]["invalid"]["reason_code"]
    stamped = {"recording_only_response": True}
    assert settle_edge(stamped, recording=True, expired=True) == ([], "rendered")
    for edge in ({}, {"recording_only_response": False}, {**stamped, "local_cli_rule_blocked": True}):
        assert settle_edge(edge, recording=True, expired=True) == ([], invalid)
    assert settle_edge(stamped, expired=True) == ([], invalid)
    assert settle_edge({"worker_handoff": "approval"}, recording=True, expired=True) == (["approval"], "approval")
