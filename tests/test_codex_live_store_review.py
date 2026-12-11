"""Settle a live Codex review on current and older residents."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_hook_artifact_compose as hook_compose
from codex_plugin_scanner.guard.native_guard_store import NativeGuardStoreUnavailable
from tests.test_guard_exact_cloud_local_once import _OneCallStore, _unavailable


@pytest.mark.parametrize("peer", ["current", "older", "lost_reply"])
def test_live_completion_settles_the_worker_reply_in_the_store(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, peer: str
) -> None:
    response = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}}
    result = {"completed": True, "action": "allow"}
    calls: list[str] = []

    class Store(_OneCallStore):
        guard_home = tmp_path

        def _native_store_call(self, method: str, args: Mapping[str, object]) -> object:
            calls.append(method)
            if method == "complete_codex_live_decision":
                assert args["fresh_allow_authorized"] is True
                return result
            assert method == "complete_codex_live_review"
            assert json.loads(str(args["fresh_review_json"])) == response
            assert "fresh_allow_authorized" not in args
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
            "r1", now="2026-10-30T00:00:00+00:00", fresh_allow_authorized=False, fresh_review=response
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
