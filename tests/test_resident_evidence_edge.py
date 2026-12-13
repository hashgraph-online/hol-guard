"""PostTool edge evidence across resident transport generations."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from codex_plugin_scanner.guard import native_execution, resident_evidence_client
from codex_plugin_scanner.guard.native_post_tool_evidence import POST_TOOL_EVIDENCE_ACK_FEATURE
from codex_plugin_scanner.guard.resident_evidence_client import (
    ResidentEvidenceClient,
    ResidentEvidenceUnavailableError,
)
from tests.test_resident_evidence_client import _answer, _install, _Status
from tests.test_resident_evidence_client import writer as writer

# pyright: reportAny=false, reportPrivateUsage=false


@pytest.mark.parametrize("lost", [False, True])
@pytest.mark.parametrize("native_handoff", [False, True])
def test_partial_post_tool_ack_submits_only_remaining_activity(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch, lost: bool, native_handoff: bool
) -> None:
    status = _Status()
    features = [POST_TOOL_EVIDENCE_ACK_FEATURE]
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
    args = {"harness": "codex", "receipt": None, "payload": {"tool_name": "fixture"}}
    if lost:
        with pytest.raises(ResidentEvidenceUnavailableError, match="client_unavailable"):
            writer.submit_post_tool_edge_evidence(**args, discovery_recorded=True)
    else:
        assert writer.submit_post_tool_edge_evidence(**args, discovery_recorded=True)

    (submission,) = calls
    assert submission["operation"] == "hook_post_tool_evidence"
    if native_handoff:
        assert submission["request"]["action"] == "submit_post_tool_activity"
        assert submission["request"]["discovery_recorded"] is True
    else:
        assert submission["request"]["action"] == "submit_remaining_post_tool_activity"
        assert "discovery_recorded" not in submission["request"]


def test_discovery_handoff_preserves_activity_at_the_legacy_size_limit(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=writer.guard_home / "hol-guard-runtime", sha256=_Status().identity.sha256),
        capabilities=SimpleNamespace(features=["resident-protocol-v2", POST_TOOL_EVIDENCE_ACK_FEATURE]),
    )
    monkeypatch.setattr(resident_evidence_client, "native_runtime_status", lambda: runtime)
    sent: list[bytes] = []
    answer = _answer({"queued": True})

    def transport(*, payload: bytes, **_kwargs: object) -> bytes:
        sent.append(payload)
        return json.dumps(answer(request=json.loads(payload)["request"])).encode("utf-8")

    monkeypatch.setattr(native_execution, "native_resident_client_request", transport)
    receipt = {"decision_id": "decision-1"}
    payload = {"tool_name": "fixture", "sample": "é" * 100}
    assert writer.submit_post_tool_edge_evidence(
        harness="codex", receipt=receipt, payload=payload, discovery_recorded=True
    )
    (legacy,) = sent
    monkeypatch.setattr(resident_evidence_client, "_MAX_REQUEST_BYTES", len(legacy))
    runtime.capabilities.features.append("hook-post-tool-discovery-handoff-v1")
    assert writer.submit_post_tool_edge_evidence(
        harness="codex", receipt=receipt, payload=payload, discovery_recorded=True
    )
    _, fallback = sent
    request = json.loads(fallback)["request"]
    assert request["action"] == "submit_remaining_post_tool_activity"
    assert request["receipt"] == receipt
    assert request["payload"] == payload


@pytest.mark.parametrize("scenario", ["combined", "older", "oversize", "lost_reply"])
def test_post_tool_edge_submits_once_or_splits_before_transport(
    writer: ResidentEvidenceClient, monkeypatch: pytest.MonkeyPatch, scenario: str
) -> None:
    status = _Status()
    features = ["hook-evidence-writer-v1", "hook-evidence-post-tool-v1"]
    if scenario != "older":
        features.append("hook-post-tool-edge-evidence-v1")
    status.capabilities = SimpleNamespace(features=features)
    monkeypatch.setattr(resident_evidence_client, "native_runtime_status", lambda: status)
    if scenario == "oversize":
        monkeypatch.setattr(resident_evidence_client, "_MAX_REQUEST_BYTES", 1000)

    calls: list[tuple[str, dict[str, object]]] = []
    answer = _answer({"queued": True})

    def respond(*, required_feature: str, request: dict[str, Any], **kwargs: Any) -> dict[str, Any] | None:
        calls.append((required_feature, request))
        if scenario == "lost_reply":
            status.capabilities = SimpleNamespace(features=[])
            return None
        return answer(request=request, **kwargs)

    _install(monkeypatch, respond)
    payload = {"tool_name": "Bash", "tool_input": {"command": "echo " + "x" * 430}}
    receipt = {"decision_id": "decision-1", "sample": "x" * 430}
    if scenario == "lost_reply":
        with pytest.raises(ResidentEvidenceUnavailableError, match="client_unavailable"):
            writer.submit_post_tool_edge_evidence(harness="codex", payload=payload, receipt=receipt)
    else:
        assert writer.submit_post_tool_edge_evidence(harness="codex", payload=payload, receipt=receipt)

    if scenario in {"combined", "lost_reply"}:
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
