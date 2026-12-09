from pathlib import Path

import pytest

from codex_plugin_scanner.guard import store_approval_facade
from codex_plugin_scanner.guard.hook_review import hook_native_review_approval
from codex_plugin_scanner.guard.native_guard_store import NativeGuardStoreUnavailable
from codex_plugin_scanner.guard.native_hook_review_binding import admit_accepted_call, native_review_settle
from codex_plugin_scanner.guard.store_approval_facade import StoreApprovalsMixin


class _PauseStore:
    def __init__(self, result: object = "pending") -> None:
        self.result = result
        self.calls: list[dict[str, object]] = []

    def native_review_pause_effect(self, **kwargs: object) -> object:
        self.calls.append(kwargs)
        return self.result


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
