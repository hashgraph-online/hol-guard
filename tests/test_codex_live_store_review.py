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


@pytest.mark.parametrize("peer", ["published", "gathered", "legacy", "lost", "invalid", "mismatch"])
def test_live_fallback_projects_once_without_repeating_an_audited_lookup(peer: str) -> None:
    projection = {"precheck": {"facts": {"request_id": "r1", "authority_resolved": False}}, "authority_resolved": False}
    calls: list[str] = []

    class Store(_OneCallStore):
        def get_approval_request(self, request_id: str) -> dict[str, object]:
            return {
                "request_id": "other" if peer == "mismatch" else request_id,
                "resolution_action": "allow",
                "harness": "codex",
            }

        def get_request_resume(self, request_id: str) -> dict[str, object]:
            assert peer == "legacy"
            return {"status": "sent"}

        def _native_store_call(self, method: str, args: Mapping[str, object]) -> object:
            assert method == "codex_live_allow_authority"
            assert args["precheck_projection"] is True
            if args.get("native_evidence"):
                calls.append("published")
                if peer == "published":
                    return projection
                raise _unavailable("native_guard_store_codex_live_evidence_required")
            calls.append("gathered")
            if peer == "lost":
                raise NativeGuardStoreUnavailable("lost")
            if peer == "invalid":
                return {"precheck": None}
            if peer == "legacy":
                return None
            return projection

    store = Store()
    if peer in {"lost", "invalid", "mismatch"}:
        with pytest.raises(NativeGuardStoreUnavailable):
            store.prepare_codex_live_fallback("r1", now="2026-10-30T00:00:00+00:00")
    else:
        reply = store.prepare_codex_live_fallback("r1", now="2026-10-30T00:00:00+00:00")
        if peer == "legacy":
            assert reply["previous"] == {"status": "sent"}
        else:
            assert reply == projection
    expected = []
    if peer != "mismatch":
        expected.append("published")
        if peer != "published":
            expected.append("gathered")
    assert calls == expected


def test_legacy_block_completes_without_caller_evidence() -> None:
    class Store(_OneCallStore):
        def get_approval_request(self, request_id: str) -> dict[str, object]:
            return {"request_id": request_id, "resolution_action": "block"}

        def get_request_resume(self, request_id: str) -> dict[str, object]:
            pytest.fail("a block does not need a review")

    store = Store(
        native=NativeGuardStoreUnavailable("lost"),
        evidence_error=OSError("unavailable"),
        reply={"completed": True, "action": "block"},
    )
    now = "2026-10-30T00:00:00+00:00"
    assert store.prepare_codex_live_fallback("r1", now=now) == {"authority_resolved": False, "precheck": None}
    assert store.complete_codex_live_decision("r1", now=now) == {"completed": True, "action": "block"}
    assert [step[0] for step in store.steps if isinstance(step, tuple)] == [
        "complete_codex_live_decision",
    ]
