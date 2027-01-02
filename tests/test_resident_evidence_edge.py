"""PostTool edge evidence across resident transport generations."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard import native_execution, resident_evidence_client
from codex_plugin_scanner.guard.resident_evidence_client import (
    ResidentEvidenceClient,
    ResidentEvidenceUnavailableError,
)
from tests.test_resident_evidence_client import _answer, _install, _Status
from tests.test_resident_evidence_client import writer as writer

# pyright: reportAny=false, reportPrivateUsage=false


@pytest.mark.parametrize(
    ("receipt_recorded", "activity_recorded", "discovered", "expected"),
    [
        (False, False, False, ["receipt", "activity"]),
        (False, False, True, ["receipt"]),
        (True, False, True, []),
        (True, False, False, ["activity"]),
        (False, True, False, ["receipt"]),
        (True, True, False, []),
    ],
)
def test_split_writer_follows_native_post_routes(
    receipt_recorded, activity_recorded, discovered, expected, monkeypatch, tmp_path
):
    from codex_plugin_scanner.guard.hook_review import hook_worker_native as worker
    from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
    from codex_plugin_scanner.guard.store import GuardStore

    calls: list[str] = []
    writer = Mock(spec=["submit_hook_edge_evidence", "submit_post_tool_activity"])
    writer.submit_hook_edge_evidence.side_effect = lambda **kw: calls.append("receipt")
    writer.submit_post_tool_activity.side_effect = lambda **kw: calls.append("activity")
    host = HookWorker(store=GuardStore(tmp_path / "guard"), activity_writer=writer, publish_native_policy=False)
    edge = {
        "event_name": "PostToolUse",
        "harness": "codex",
        "result": {},
        "harness_response": {},
        "receipt": {"decision_id": "decision-1"},
        "receipt_recorded": receipt_recorded,
        "activity_recorded": activity_recorded,
        "post_tool_discovery_recorded": discovered,
    }
    monkeypatch.setattr(worker, "dispatch_native_review", lambda *args, **kw: (edge, False))
    try:
        assert host._review_native_edge_with_snapshot(
            harness="codex",
            default_harness="codex",
            payload={"tool_name": "Bash"},
            event_name="PostToolUse",
            home_dir=tmp_path,
            guard_home=tmp_path / "guard",
            workspace=None,
            deadline=None,
            policy_snapshot=None,
            recording_only=False,
            claim_saved_approval=False,
        ) == ({}, True)
    finally:
        host.close()
    assert calls == expected


@pytest.mark.parametrize("settled", [False, True])
def test_completed_pre_edge_never_reaches_writer(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch, settled: bool
) -> None:
    queued = Mock()
    monkeypatch.setattr(writer, "_queued", queued)
    assert not writer.submit_hook_edge_evidence(
        receipt={"decision_id": "already-recorded"},
        receipt_recorded=True,
        activity={"harness": "codex", "payload": {}, "response": {}, "settled": settled},
        activity_recorded=True,
    )
    queued.assert_not_called()


@pytest.mark.parametrize("lost", [False, True])
@pytest.mark.parametrize("native_handoff", [False, True])
def test_partial_post_tool_ack_submits_only_remaining_activity(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch, lost: bool, native_handoff: bool
) -> None:
    status = _Status()
    features = ["post-tool-evidence-ack-v1"]
    if native_handoff:
        features.append("hook-post-tool-discovery-handoff-v1")
    status.capabilities = SimpleNamespace(features=features)
    monkeypatch.setattr(resident_evidence_client, "native_runtime_status", lambda: status)
    calls: list[dict[str, Any]] = []
    answer = _answer({"queued": True})

    def respond(**kwargs: Any) -> dict[str, Any] | None:
        calls.append(kwargs)
        return None if lost else answer(**kwargs)

    _install(monkeypatch, respond)

    def submit() -> bool:
        return writer.submit_post_tool_edge_evidence(
            harness="codex", receipt=None, payload={"tool_name": "fixture"}, discovery_recorded=True
        )

    if lost:
        with pytest.raises(ResidentEvidenceUnavailableError, match="client_unavailable"):
            submit()
    else:
        assert submit()

    (submission,) = calls
    if native_handoff:
        assert submission["operation"] == "hook_post_tool_resume"
        assert submission["request"]["action"] == "submit_post_tool_activity"
    else:
        assert submission["operation"] == "hook_post_tool_evidence"
        assert submission["request"]["action"] == "submit_remaining_post_tool_activity"


@pytest.mark.parametrize(
    "scenario", ["combined", "older", "oversize", "lost_reply", "older_receipt_refused", "older_receipt_lost"]
)
def test_post_tool_edge_submits_once_or_splits_before_transport(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch, scenario: str
) -> None:
    status = _Status()
    features = ["hook-evidence-writer-v1", "hook-evidence-post-tool-v1"]
    if not scenario.startswith("older"):
        features.append("hook-post-tool-edge-evidence-v1")
    status.capabilities = SimpleNamespace(features=features)
    monkeypatch.setattr(resident_evidence_client, "native_runtime_status", lambda: status)
    if scenario == "oversize":
        monkeypatch.setattr(resident_evidence_client, "_MAX_REQUEST_BYTES", 1000)

    calls: list[tuple[str, dict[str, object]]] = []
    answer = _answer({"queued": True})

    def respond(*, required_feature: str, request: dict[str, Any], **kwargs: Any) -> dict[str, Any] | None:
        calls.append((required_feature, request))
        if scenario in {"lost_reply", "older_receipt_lost"}:
            status.capabilities = SimpleNamespace(features=[])
            return None
        if scenario == "older_receipt_refused" and request["action"] == "submit_native_decision_receipt":
            return _answer({"queued": False})(request=request, **kwargs)
        return answer(request=request, **kwargs)

    _install(monkeypatch, respond)
    payload = {"tool_name": "Bash", "tool_input": {"command": "echo " + "x" * 430}}
    receipt = {"decision_id": "decision-1", "sample": "x" * 430}
    if scenario in {"lost_reply", "older_receipt_lost"}:
        with pytest.raises(ResidentEvidenceUnavailableError, match="client_unavailable"):
            writer.submit_post_tool_edge_evidence(harness="codex", payload=payload, receipt=receipt)
    elif scenario == "older_receipt_refused":
        assert not writer.submit_post_tool_edge_evidence(harness="codex", payload=payload, receipt=receipt)
    else:
        assert writer.submit_post_tool_edge_evidence(harness="codex", payload=payload, receipt=receipt)

    if scenario in {"older_receipt_refused", "older_receipt_lost"}:
        assert [(feature, request["action"]) for feature, request in calls] == [
            ("hook-evidence-writer-v1", "submit_native_decision_receipt"),
        ]
    elif scenario in {"combined", "lost_reply"}:
        ((feature, request),) = calls
        assert feature == "hook-post-tool-edge-evidence-v1"
        assert request["action"] == "submit_post_tool_activity"
        assert request["receipt"] == receipt
        assert request["payload"] == payload
    else:
        assert [(feature, request["action"]) for feature, request in calls] == [
            ("hook-evidence-writer-v1", "submit_native_decision_receipt"),
            ("hook-evidence-post-tool-v1", "submit_post_tool_activity"),
        ]
        assert calls[0][1]["receipt"] == receipt
        assert calls[1][1]["payload"] == payload


@pytest.mark.parametrize("scenario", ["v2", "older", "lost_reply"])
def test_post_tool_edge_receipt_only_omits_activity_and_uses_one_call(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch, scenario: str
) -> None:
    status = _Status()
    features = ["hook-evidence-writer-v1", "hook-post-tool-edge-evidence-v1"]
    if scenario != "older":
        features.append("hook-post-tool-edge-evidence-v2")
    status.capabilities = SimpleNamespace(features=features)
    monkeypatch.setattr(resident_evidence_client, "native_runtime_status", lambda: status)
    sent: list[tuple[str, dict[str, object]]] = []
    answer = _answer({"queued": True})

    def respond(*, required_feature: str, request: dict[str, Any], **kwargs: Any) -> dict[str, Any] | None:
        sent.append((required_feature, request))
        if scenario == "lost_reply":
            return None
        return answer(request=request, **kwargs)

    _install(monkeypatch, respond)
    receipt = {"decision_id": "decision-1"}
    if scenario == "lost_reply":
        with pytest.raises(ResidentEvidenceUnavailableError, match="client_unavailable"):
            writer.submit_post_tool_edge_evidence(harness="codex", payload=None, receipt=receipt)
    else:
        assert writer.submit_post_tool_edge_evidence(harness="codex", payload=None, receipt=receipt)

    ((feature, request),) = sent
    assert {"harness", "event", "payload"}.isdisjoint(request)
    assert request["receipt"] == receipt
    if scenario == "older":
        assert feature == "hook-evidence-writer-v1"
        assert request["action"] == "submit_native_decision_receipt"
    else:
        assert feature == "hook-post-tool-edge-evidence-v2"
        assert request["action"] == "submit_post_tool_activity"


@pytest.mark.parametrize("receipt_only", [False, True])
@pytest.mark.parametrize("lost_reply", [False, True])
def test_single_post_tool_item_uses_the_launcher_route_and_preserves_fatal_ack(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch, receipt_only: bool, lost_reply: bool
) -> None:
    status = _Status()
    feature = "hook-post-tool-single-evidence-route-v1"
    status.capabilities = SimpleNamespace(features=[feature])
    monkeypatch.setattr(resident_evidence_client, "native_runtime_status", lambda: status)
    writer._fatal_ack = "fatal-1"
    receipt = {"decision_id": "decision-1"} if receipt_only else None
    activity = None if receipt_only else {"tool_name": "Bash"}
    sent: list[dict[str, Any]] = []
    answer = _answer({"queued": True})

    def respond(*, request: dict[str, Any], **kwargs: Any) -> dict[str, Any] | None:
        sent.append(request)
        assert kwargs["operation"] == "hook_post_tool_single_evidence"
        assert kwargs["required_feature"] == feature
        assert kwargs["status"] is status
        return None if lost_reply else answer(request=request, **kwargs)

    _install(monkeypatch, respond)
    if lost_reply:
        with pytest.raises(ResidentEvidenceUnavailableError, match="client_unavailable"):
            writer.submit_post_tool_edge_evidence(harness="codex", payload=activity, receipt=receipt)
    else:
        assert writer.submit_post_tool_edge_evidence(harness="codex", payload=activity, receipt=receipt)
    (request,) = sent
    assert request["store_fatal_ack"] == "fatal-1"
    assert request["action"] == "submit_post_tool_activity"
    if receipt_only:
        assert request["receipt"] == receipt
        assert {"harness", "event", "payload"}.isdisjoint(request)
    else:
        assert "receipt" not in request
        assert request["event"] == "PostToolUse"
        assert request["payload"] == activity
    assert writer._fatal_ack == ("fatal-1" if lost_reply else None)


@pytest.mark.parametrize("receipt_only", [False, True])
def test_single_post_tool_item_falls_back_before_transport_when_envelope_is_too_large(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch, receipt_only: bool
) -> None:
    runtime = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=writer.guard_home / "hol-guard-runtime", sha256=_Status().identity.sha256),
        capabilities=SimpleNamespace(
            features=[
                "resident-protocol-v2",
                "hook-evidence-writer-v1",
                "hook-evidence-post-tool-v1",
                "hook-post-tool-single-evidence-route-v1",
            ],
        ),
    )
    monkeypatch.setattr(resident_evidence_client, "native_runtime_status", lambda: runtime)
    receipt = {"decision_id": "decision-1", "sample": "é" * 100} if receipt_only else None
    activity = None if receipt_only else {"tool_name": "Bash", "sample": "é" * 100}
    sent: list[bytes] = []
    answer = _answer({"queued": True})

    def transport(*, payload: bytes, **_kwargs: object) -> bytes:
        sent.append(payload)
        return json.dumps(answer(request=json.loads(payload)["request"])).encode("utf-8")

    monkeypatch.setattr(native_execution, "native_resident_client_request", transport)
    writer._fatal_ack = "fatal-1"
    assert writer.submit_post_tool_edge_evidence(harness="codex", receipt=receipt, payload=activity)
    (first,) = sent
    assert json.loads(first)["operation"] == "hook_post_tool_single_evidence"
    monkeypatch.setattr(resident_evidence_client, "_MAX_REQUEST_BYTES", len(first) - 1)

    writer._fatal_ack = "fatal-1"
    assert writer.submit_post_tool_edge_evidence(harness="codex", receipt=receipt, payload=activity)
    _, fallback = sent
    envelope = json.loads(fallback)
    assert envelope["operation"] == "hook_evidence_writer"
    request = envelope["request"]
    assert request["store_fatal_ack"] == "fatal-1"
    if receipt_only:
        assert request["action"] == "submit_native_decision_receipt"
        assert request["receipt"] == receipt
    else:
        assert request["action"] == "submit_post_tool_activity"
        assert request["payload"] == activity
    assert writer._fatal_ack is None


def test_oversized_activity_keeps_the_ack_protocol_after_receipt_split(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    status = _Status()
    status.capabilities = SimpleNamespace(
        features=["post-tool-evidence-ack-v1", "hook-evidence-writer-v1", "hook-evidence-post-tool-v1"]
    )
    monkeypatch.setattr(resident_evidence_client, "native_runtime_status", lambda: status)
    monkeypatch.setattr(resident_evidence_client, "_MAX_REQUEST_BYTES", 1000)
    answer = _answer({"queued": True})
    _install(monkeypatch, answer)
    with pytest.raises(ResidentEvidenceUnavailableError, match="exceeds the transport limit"):
        writer.submit_post_tool_edge_evidence(
            harness="codex", receipt={"decision_id": "decision-1"}, payload={"sample": "x" * 2000}
        )
    with pytest.raises(ResidentEvidenceUnavailableError, match="exceeds the transport limit"):
        writer.submit_post_tool_activity(harness="codex", event="PostToolUseFailure", payload={"sample": "x" * 2000})
    assert [frame["action"] for frame in answer.sent] == ["submit_native_decision_receipt"]


@pytest.mark.parametrize("post", [True, False])
def test_bound_feature_refusal_never_replays_a_receipt(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch, post: bool
) -> None:
    status = _Status()
    status.capabilities = SimpleNamespace(features=["hook-edge-evidence-v1", "hook-post-tool-edge-evidence-v1"])
    monkeypatch.setattr(resident_evidence_client, "native_runtime_status", lambda: status)
    reason = "post_tool_edge_feature_missing" if post else "hook_edge_evidence_feature_missing"
    answer = _answer({}, status="error", code=reason)
    _install(monkeypatch, answer)
    receipt = {"decision_id": "decision-1"}
    with pytest.raises(ResidentEvidenceUnavailableError, match=reason):
        if post:
            writer.submit_post_tool_edge_evidence(harness="codex", receipt=receipt, payload={})
        else:
            writer.submit_hook_edge_evidence(
                receipt=receipt, receipt_recorded=False, activity=None, activity_recorded=True
            )
    assert len(answer.sent) == 1


@pytest.mark.parametrize("reason", ["writer_unavailable", "post_tool_edge_request_too_large"])
def test_single_post_tool_item_preserves_the_bound_writer_refusal(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    runtime = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=writer.guard_home / "hol-guard-runtime", sha256=_Status().identity.sha256),
        capabilities=SimpleNamespace(features=["resident-protocol-v2", "hook-post-tool-single-evidence-route-v1"]),
    )
    monkeypatch.setattr(resident_evidence_client, "native_runtime_status", lambda: runtime)
    writer._fatal_ack = "fatal-1"
    answer = _answer({}, status="error", code=reason)

    def transport(*, payload: bytes, **_kwargs: object) -> bytes:
        envelope = json.loads(payload)
        assert envelope["operation"] == "hook_post_tool_single_evidence"
        return json.dumps(answer(request=envelope["request"])).encode("utf-8")

    monkeypatch.setattr(native_execution, "native_resident_client_request", transport)
    with pytest.raises(ResidentEvidenceUnavailableError, match=f"resident_evidence_client_{reason}"):
        writer.submit_post_tool_edge_evidence(harness="codex", receipt={"decision_id": "decision-1"}, payload=None)
    (request,) = answer.sent
    assert request["store_fatal_ack"] == "fatal-1"
    assert writer._fatal_ack is None
