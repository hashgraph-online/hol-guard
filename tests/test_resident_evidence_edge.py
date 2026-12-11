"""PostTool edge evidence across resident transport generations."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from codex_plugin_scanner.guard import resident_evidence_client
from codex_plugin_scanner.guard.resident_evidence_client import (
    ResidentEvidenceClient,
    ResidentEvidenceUnavailableError,
)
from tests.test_resident_evidence_client import _answer, _install, _Status
from tests.test_resident_evidence_client import writer as writer

# pyright: reportAny=false, reportPrivateUsage=false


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
