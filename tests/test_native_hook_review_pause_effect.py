from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_hook_review_pause as pause_transport
from codex_plugin_scanner.guard import store_approval_facade
from codex_plugin_scanner.guard.hook_review import hook_native_review_approval, hook_native_review_pause_selection
from codex_plugin_scanner.guard.native_guard_store import NativeGuardStoreUnavailable
from codex_plugin_scanner.guard.native_hook_review_binding import admit_accepted_call, native_review_settle
from codex_plugin_scanner.guard.native_hook_review_pause import PausePlan
from codex_plugin_scanner.guard.store_approval_facade import StoreApprovalsMixin


class _PauseStore:
    def __init__(self, result: object = "pending") -> None:
        self.result = result
        self.calls: list[dict[str, object]] = []

    def native_review_pause_effect(self, **kwargs: object) -> object:
        self.calls.append(kwargs)
        return self.result


def _review_evidence(*, receipt_only: bool = False) -> dict[str, object]:
    return {
        "policy_binding_valid": True,
        "binding": "review-hash",
        "token": "exact-token",
        "once_only_reason": None,
        "payload_facts": {
            "is_command": True,
            "tool_name": "Bash",
            "launch_target": "make build",
            "artifact_id": "artifact",
            "connector_candidate": False,
            "receipt_only": receipt_only,
            "package_review_reason": None,
        },
    }


@pytest.mark.parametrize("projected", [True, False])
@pytest.mark.parametrize(
    "case", ["saved_deny", "expired_saved", "expired_custom", "expired_pending", "reuse", "disappeared"]
)
def test_pause_reuse_plan_keeps_the_review_and_spend_boundaries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, projected: bool, case: str
) -> None:
    review = hook_native_review_approval
    clock = SimpleNamespace(monotonic=lambda: 10.0, time=lambda: 100.0)
    monkeypatch.setattr(hook_native_review_pause_selection, "time", clock)
    lookups: list[dict[str, object]] = []
    standalone: list[object] = []
    expired = case.startswith("expired_")
    saved = case in {"saved_deny", "expired_saved"}
    custom = case == "expired_custom"

    class Store:
        def native_review_pause_effect(self, *, action: str, method: str, args: dict[str, object]) -> object:
            assert action == "reuse" and method == "settle_native_review_reuse"
            assert args["artifact_hash"] == "review-hash"
            lookups.append(args)
            if args["spend"] is True:
                return None if case == "disappeared" else "allowed"
            if projected and "pause_plan" in args:
                if saved:
                    return {"reuse": "pending", "action": "saved_decision", "without_reuse": None}
                if custom:
                    return {"reuse": "pending", "action": "custom_response", "without_reuse": None}
                fallback = "containment" if case == "disappeared" else "queue"
                return {"reuse": "pending", "action": "reuse", "without_reuse": fallback}
            return "pending"

    def plan(inputs: dict[str, object], **_kwargs: object) -> PausePlan:
        standalone.append(inputs["reuse"])
        if inputs["saved_decision"]:
            return PausePlan("saved_decision")
        return PausePlan("reuse") if inputs["reuse"] else PausePlan("containment")

    monkeypatch.setattr(review, "native_hook_review_pause", plan)
    monkeypatch.setattr(review, "native_exact_command_block_response", lambda *_a, **_k: None)
    monkeypatch.setattr(
        review,
        "native_saved_decision_response",
        lambda *_a, **_k: {"decision": "deny", "status": "saved"} if saved else None,
    )
    monkeypatch.setattr(review, "admit_accepted_call", lambda *_a, **kwargs: kwargs["response"])
    monkeypatch.setattr(review, "kept_for_retry", lambda *_a, **_k: {"decision": "deny", "status": "pending"})
    monkeypatch.setattr(review, "native_render_cli", lambda *_a, **_k: ("document", {"decision": "allow"}))
    monkeypatch.setattr(review, "native_render_containment_review", lambda *_a, **_k: {"decision": "deny"})

    verdict = review.pause_native_pre_tool_for_approval(
        Store(),
        harness="codex",
        payload={"tool_name": "Bash", "tool_input": {"command": "make build"}},
        native_result={"decision": "deny", "policy_action": "review"},
        native_receipt=None,
        workspace=tmp_path,
        guard_home=tmp_path,
        deadline=9.0 if expired else 11.0,
        local_cli_rule={"harness_response": {"decision": "deny", "status": "custom"}} if custom else None,
        review_evidence=_review_evidence(receipt_only=case == "disappeared"),
    )
    assert verdict["decision"] == ("allow" if case == "reuse" else "deny")
    if saved:
        assert verdict["status"] == "saved"
    elif expired:
        assert verdict["status"] == ("custom" if custom else "pending")
    assert lookups[0]["peek"] is True and lookups[0]["spend"] is False
    assert "pause_plan" in lookups[0]
    if expired:
        assert "terminal_selection" not in lookups[0] and "spend_before_ms" not in lookups[0]
    if case in {"reuse", "disappeared"}:
        assert len(lookups) == 2 and lookups[1]["spend"] is True
        assert lookups[1]["spend_before_ms"] == 101000
        assert "pause_plan" not in lookups[1]
    else:
        assert len(lookups) == 1
    if projected or expired:
        assert standalone == []
    else:
        assert standalone == (["pending", None] if case == "disappeared" else ["pending"])


def test_pending_pause_rejects_a_projection_that_queues_a_review(tmp_path: Path) -> None:
    store = _PauseStore({"reuse": "pending", "action": "queue", "without_reuse": None})
    with pytest.raises(pause_transport.NativeHookReviewPauseError, match="unavailable"):
        pause_transport.native_hook_review_pause_preview(
            store,
            harness="codex",
            artifact_id="artifact",
            tool_name="Bash",
            launch_target="make build",
            workspace=tmp_path,
            identity="review-hash",
            inputs={
                "saved_decision": False,
                "custom_response": False,
                "containment_receipt_only": False,
                "package_response": False,
            },
        )


@pytest.mark.parametrize("outcome", ["allowed", "blocked", "pending", "lost", "gone", "oversize", "witness_only"])
def test_terminal_reuse_owns_the_spend_and_receipt_without_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    review = hook_native_review_approval
    monkeypatch.setattr(
        hook_native_review_pause_selection, "time", SimpleNamespace(monotonic=lambda: 10.0, time=lambda: 100.0)
    )
    if outcome == "oversize":
        monkeypatch.setattr(pause_transport, "GUARD_STORE_MAX_REQUEST_BYTES", 1)
    calls: list[tuple[str, dict[str, object]]] = []
    payload = {"tool_name": "Bash", "tool_use_id": "call-fixture", "tool_input": {"command": "make build"}}
    allowed = outcome in {"allowed", "oversize", "witness_only"}
    has_relay = outcome != "witness_only"

    class Store:
        def native_review_pause_effect(self, *, action: str, method: str, args: dict[str, object]) -> object:
            assert action == "reuse"
            assert args["artifact_hash"] == "review-hash"
            calls.append((method, args))
            if len(calls) == 1:
                assert method == "settle_native_review_reuse" and args["spend"] is False
                assert args["include_terminal_reuse"] is True
                return {"reuse": "pending", "action": "reuse", "without_reuse": "containment", "terminal_reuse": True}
            assert len(calls) == 2 and args["spend"] is True
            assert args["spend_before_ms"] == 101000
            if outcome == "oversize":
                assert method == "settle_native_review_reuse" and "terminal_review" not in args
                return "allowed"
            assert method == "complete_native_review_reuse"
            assert args["terminal_review"] == {
                "verdict": {"decision": "deny", "policy_action": "review"},
                "payload": payload if has_relay else {"tool_name": "Bash", "tool_use_id": "call-fixture"},
                "relay_launch": {"workspace": str(tmp_path), "home_dir": str(tmp_path)} if has_relay else None,
            }
            if outcome == "lost":
                return None
            if outcome == "gone":
                return {"reuse": None, "response": None}
            if outcome == "pending":
                return {"reuse": "pending", "response": None}
            if allowed:
                return {"reuse": "allowed", "response": {"decision": "allow", "approval_reuse_status": "accepted"}}
            return {"reuse": "blocked", "response": {"decision": "deny", "approval_reuse_status": "blocked"}}

    def unexpected(*_args, **_kwargs):
        pytest.fail("terminal settlement must not return to the legacy render, admission, or planner")

    monkeypatch.setattr(review, "native_hook_review_pause", unexpected)
    monkeypatch.setattr(review, "native_exact_command_block_response", lambda *_a, **_k: None)
    monkeypatch.setattr(review, "native_saved_decision_response", lambda *_a, **_k: None)
    monkeypatch.setattr(
        review,
        "native_render_cli",
        (lambda *_a, **_k: ("document", {"decision": "allow"})) if outcome == "oversize" else unexpected,
    )
    monkeypatch.setattr(
        review,
        "admit_accepted_call",
        (lambda *_a, **kwargs: kwargs["response"]) if outcome == "oversize" else unexpected,
    )
    monkeypatch.setattr(review, "native_render_containment_review", lambda *_a, **_k: {"decision": "deny"})
    monkeypatch.setattr(review, "kept_for_retry", lambda *_a, **_k: {"decision": "deny", "reason_code": "kept"})
    monkeypatch.setattr(
        review, "fail_closed_pre_tool", lambda *_a, **kwargs: {"decision": "deny", "reason_code": kwargs["reason_code"]}
    )

    response = review.pause_native_pre_tool_for_approval(
        Store(),
        harness="codex",
        payload=payload,
        native_result={"decision": "deny", "policy_action": "review"},
        native_receipt=None,
        workspace=tmp_path,
        guard_home=tmp_path,
        home_dir=tmp_path if has_relay else None,
        deadline=11.0,
        review_evidence=_review_evidence(receipt_only=outcome == "gone"),
    )

    assert response["decision"] == ("allow" if allowed else "deny")
    assert len(calls) == 2
    if outcome == "blocked":
        assert response["approval_reuse_status"] == "blocked"
    if outcome == "lost":
        assert response["reason_code"] == "native_review_reuse_completion_unavailable"
    if outcome == "pending":
        assert response["reason_code"] == "kept"


def test_reuse_settle_prefers_the_pause_effect_bridge() -> None:
    store = _PauseStore("allowed")

    assert (
        native_review_settle(
            store,
            harness="claude-code",
            artifact_id="artifact",
            tool_name="Bash",
            launch_target="cat package.json",
            workspace=Path("/workspace"),
            identity="review-hash",
            spend=True,
            spend_before_ms=1234,
        )
        == "allowed"
    )
    assert len(store.calls) == 1
    call = store.calls[0]
    assert call["action"] == "reuse"
    assert call["method"] == "settle_native_review_reuse"
    assert call["args"]["spend"] is True  # type: ignore[index]
    assert call["args"]["spend_before_ms"] == 1234  # type: ignore[index]


class _LegacySettleStore:
    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    def settle_native_review_reuse(self, **kwargs: object) -> str:
        self.calls.append(kwargs)
        return "blocked"


def test_reuse_settle_falls_back_for_an_older_store() -> None:
    store = _LegacySettleStore()

    assert (
        native_review_settle(
            store,
            harness="claude-code",
            artifact_id="artifact",
            tool_name="Bash",
            launch_target="cat package.json",
            workspace=Path("/workspace"),
            identity="review-hash",
            spend=False,
            peek=True,
        )
        == "blocked"
    )
    assert store.calls[0]["peek"] is True


class _BridgeUnavailableStore(_LegacySettleStore):
    def native_review_pause_effect(self, **_kwargs: object) -> object:
        error = RuntimeError("older resident")
        error.reason = "native_guard_store_method_unknown"  # type: ignore[attr-defined]
        raise error


def test_reuse_settle_retries_the_direct_method_when_bridge_is_unknown() -> None:
    store = _BridgeUnavailableStore()

    assert (
        native_review_settle(
            store,
            harness="claude-code",
            artifact_id="artifact",
            tool_name="Bash",
            launch_target="cat package.json",
            workspace=Path("/workspace"),
            identity="review-hash",
            spend=False,
            peek=True,
        )
        == "blocked"
    )
    assert store.calls[0]["peek"] is True


class _AdmissionBridgeStore:
    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    def native_review_pause_effect(self, **kwargs: object) -> object:
        self.calls.append(kwargs)
        return True


class _AdmissionBridgeUnavailableStore:
    def __init__(self) -> None:
        self.bridge_calls: list[dict[str, object]] = []
        self.direct_calls: list[dict[str, object]] = []

    def native_review_pause_effect(self, **kwargs: object) -> object:
        self.bridge_calls.append(kwargs)
        error = RuntimeError("older resident")
        error.reason = "native_guard_store_method_unknown"  # type: ignore[attr-defined]
        raise error

    def record_native_review_admission(self, **kwargs: object) -> object:
        self.direct_calls.append(kwargs)
        return True


def test_accepted_saved_review_uses_the_pause_effect_bridge() -> None:
    store = _AdmissionBridgeStore()
    response = {"decision": "allow", "approval_reuse_status": "accepted"}

    assert (
        admit_accepted_call(
            store,
            harness="claude-code",
            payload={"tool_name": "Bash", "tool_use_id": "call-1"},
            response=response,
            pause_action="saved_decision",
        )
        is response
    )
    assert store.calls[0]["action"] == "saved_decision"
    assert store.calls[0]["method"] == "record_native_review_admission"
    assert store.calls[0]["args"]["payload"]["tool_use_id"] == "call-1"  # type: ignore[index]


def test_accepted_saved_review_falls_back_to_direct_admission_with_relay_call() -> None:
    store = _AdmissionBridgeUnavailableStore()
    response = {"decision": "allow", "approval_reuse_status": "accepted"}

    assert (
        admit_accepted_call(
            store,
            harness="codex",
            payload={"tool_name": "Bash", "tool_use_id": "call-2"},
            response=response,
            relay_launch={"workspace": "/workspace", "home_dir": "/home"},
            pause_action="saved_decision",
        )
        is response
    )
    assert len(store.bridge_calls) == 1
    assert len(store.direct_calls) == 1
    assert store.direct_calls[0]["relay_call"] == {
        "workspace": "/workspace",
        "home_dir": "/home",
        "payload": {"tool_name": "Bash", "tool_use_id": "call-2"},
    }


def test_accepted_saved_review_without_pause_action_uses_direct_admission() -> None:
    store = _AdmissionBridgeUnavailableStore()
    response = {"decision": "allow", "approval_reuse_status": "accepted"}

    assert (
        admit_accepted_call(
            store,
            harness="codex",
            payload={"tool_name": "Bash", "tool_use_id": "call-3"},
            response=response,
        )
        is response
    )
    assert store.bridge_calls == []
    assert len(store.direct_calls) == 1
    assert store.direct_calls[0]["payload"] == {"tool_name": "Bash", "tool_use_id": "call-3"}


class _Facade(StoreApprovalsMixin):
    guard_home = Path("/guard-home")

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, object]]] = []

    def _native_store_call(self, method: str, args: dict[str, object]) -> object:
        self.calls.append((method, args))
        return {"request_id": "queued", "row": {"request_id": "queued"}}


def test_queue_pause_effect_uses_the_bridge_method(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(store_approval_facade, "_with_approval_hints", lambda rows, _home: rows)
    store = _Facade()

    queued = store.queue_native_review_pause_effect(
        None,
        "2026-12-06T00:00:00+00:00",
        review_input={"review": "shaped"},
        hint={"deadline_left_ms": 25},
    )

    assert queued == {"request_id": "queued"}
    assert len(store.calls) == 1
    method, args = store.calls[0]
    assert method == "hook_review_pause_effect"
    assert args["action"] == "queue"
    assert args["method"] == "queue_native_review"
    assert args["args"]["return_row"] is True  # type: ignore[index]


class _QueueBridgeUnavailableFacade(_Facade):
    def native_review_pause_effect(self, **_kwargs: object) -> object:
        error = NativeGuardStoreUnavailable("older resident")
        error.reason = "native_guard_store_method_unknown"
        raise error

    def _native_queue_call(self, method: str, args: dict[str, object]) -> object:
        self.calls.append((method, args))
        return {"request_id": "queued", "row": {"request_id": "queued"}}


def test_queue_pause_effect_retries_the_legacy_method_when_bridge_is_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(store_approval_facade, "_with_approval_hints", lambda rows, _home: rows)
    store = _QueueBridgeUnavailableFacade()

    queued = store.queue_native_review_pause_effect(
        None,
        "2026-12-06T00:00:00+00:00",
        review_input={"review": "shaped"},
    )

    assert queued == {"request_id": "queued"}
    assert store.calls[0][0] == "queue_native_review"


def test_legacy_queue_path_remains_available(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(store_approval_facade, "_with_approval_hints", lambda rows, _home: rows)
    store = _Facade()
    queued = store.queue_native_review(
        None,
        "2026-12-06T00:00:00+00:00",
        review_input={"review": "shaped"},
    )

    assert queued == {"request_id": "queued"}
    assert store.calls[0][0] == "queue_native_review"


class _LegacyQueueStore:
    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    def queue_native_review(self, *_args: object, **kwargs: object) -> object:
        self.calls.append(kwargs)
        return {"request_id": "queued", "row": {"request_id": "queued"}}


class _BridgeQueueStore(_LegacyQueueStore):
    def queue_native_review_pause_effect(self, *_args: object, **kwargs: object) -> object:
        self.calls.append({"pause_effect": True, **kwargs})
        return {"request_id": "queued", "row": {"request_id": "queued"}}


def test_hook_queue_prefers_the_pause_effect_store_method(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    store = _BridgeQueueStore()
    monkeypatch.setattr(hook_native_review_approval, "native_review_input", lambda *_a, **_k: {})
    monkeypatch.setattr(hook_native_review_approval, "native_review_approval_center_url", lambda _store: "url")

    queued = hook_native_review_approval.queue_native_pre_tool_review(
        store,
        harness="claude-code",
        payload={},
        native_result={},
        native_receipt=None,
        workspace=None,
        guard_home=tmp_path,
        exact_token=None,
        review_binding=None,
        policy_binding_verified=True,
    )

    assert queued == {"request_id": "queued", "row": {"request_id": "queued"}}
    assert store.calls[0]["pause_effect"] is True


def test_hook_queue_falls_back_to_an_older_store(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    store = _LegacyQueueStore()
    monkeypatch.setattr(hook_native_review_approval, "native_review_input", lambda *_a, **_k: {})
    monkeypatch.setattr(hook_native_review_approval, "native_review_approval_center_url", lambda _store: "url")

    queued = hook_native_review_approval.queue_native_pre_tool_review(
        store,
        harness="claude-code",
        payload={},
        native_result={},
        native_receipt=None,
        workspace=None,
        guard_home=tmp_path,
        exact_token=None,
        review_binding=None,
        policy_binding_verified=True,
    )

    assert queued == {"request_id": "queued", "row": {"request_id": "queued"}}
    assert store.calls[0]["bound_bash"] is False
