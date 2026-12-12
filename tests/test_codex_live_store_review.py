"""Settle a live Codex review on current and older residents."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_hook_artifact_compose as hook_compose
from codex_plugin_scanner.guard.native_guard_store import NativeGuardStoreUnavailable
from tests.test_guard_exact_cloud_local_once import _OneCallStore, _unavailable


def test_live_completion_passes_the_original_review_input_to_the_native_admission(tmp_path: Path) -> None:
    response = {"approval_reuse_status": "accepted"}
    original = {"original": {"hook_input": '{"tool_name":"Bash"}'}, "workspace": str(tmp_path)}
    answer = {"completed": True, "action": "allow", "review_admission_handled": True}
    calls: list[str] = []

    class Store(_OneCallStore):
        guard_home = tmp_path

        def _native_store_call(self, method: str, args: Mapping[str, object]) -> object:
            calls.append(method)
            assert args["original_review_input"] == original
            assert "fresh_review_admission_json" not in args
            assert "review_admission_json" not in args
            return answer

    assert (
        Store().complete_codex_live_decision(
            "r1",
            now="2026-10-30T00:00:00+00:00",
            fresh_allow_authorized=False,
            fresh_review=response,
            original_review_input=original,
        )
        == answer
    )
    assert calls == ["complete_codex_live_review"]


@pytest.mark.parametrize("peer", ["current", "older", "lost_reply"])
@pytest.mark.parametrize("accepted", [False, True])
def test_live_completion_settles_the_worker_reply_in_the_store(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, peer: str, accepted: bool
) -> None:
    response: dict[str, object] = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}}
    if accepted:
        response["approval_reuse_status"] = "accepted"
    admission = {"payload": {"tool_name": "Bash", "tool_use_id": "call-1"}}
    result = {"completed": True, "action": "allow"}
    calls: list[str] = []

    class Store(_OneCallStore):
        guard_home = tmp_path

        def _native_store_call(self, method: str, args: Mapping[str, object]) -> object:
            calls.append(method)
            if method == "complete_codex_live_decision":
                assert args["fresh_allow_authorized"] is True
                assert "review_admission_json" not in args
                assert "fresh_review_admission_json" not in args
                return result
            assert method == "complete_codex_live_review"
            assert json.loads(str(args["fresh_review_json"])) == response
            assert "fresh_allow_authorized" not in args
            assert json.loads(str(args["fresh_review_admission_json"])) == admission
            assert "review_admission_json" not in args
            if peer == "older":
                raise _unavailable("native_guard_store_method_unknown")
            if peer == "lost_reply":
                raise NativeGuardStoreUnavailable("dropped")
            return result

    def legacy(kind, fields, *, guard_home):
        assert peer == "older"
        assert kind == "codex_live_allow_settle"
        assert fields == {"fresh_review": response}
        assert guard_home == tmp_path
        calls.append("legacy")
        return {"fresh_allow_authorized": True}

    monkeypatch.setattr(hook_compose, "native_hook_compose", legacy)
    store = Store()

    def complete() -> dict[str, object]:
        return store.complete_codex_live_decision(
            "r1",
            now="2026-10-30T00:00:00+00:00",
            fresh_allow_authorized=False,
            fresh_review=response,
            review_admission=admission,
        )

    if peer == "lost_reply":
        with pytest.raises(NativeGuardStoreUnavailable):
            complete()
    else:
        assert complete() == result
    assert calls == (
        ["complete_codex_live_review", "legacy", "complete_codex_live_decision"]
        if peer == "older"
        else ["complete_codex_live_review"]
    )
