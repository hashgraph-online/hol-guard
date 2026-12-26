"""Lifecycle and barrier tests for native snapshot publication."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest

import codex_plugin_scanner.guard.native_policy_snapshot as snapshot_module
from codex_plugin_scanner.guard import native_policy_snapshot_publisher as publisher_api
from codex_plugin_scanner.guard.native_policy_snapshot import (
    NATIVE_POLICY_SNAPSHOT_CACHE_NAME,
    NativePolicySnapshotPublisher,
    notify_native_policy_mutation,
    snapshot_bytes_v3,
)
from codex_plugin_scanner.guard.store import GuardStore

from .native_policy_snapshot_test_fixtures import _ack, _config, _resident_generation_for_home, _status

# Split modules are implementation containers; the compatibility façade imports
# their test functions so the historical test path keeps identical collection.
__test__ = False


def _await_error(publisher: NativePolicySnapshotPublisher, expected: str) -> str | None:
    """The publisher's error once it is ``expected``, else whatever it holds.

    The publisher sends and judges its request on its own thread, so the error
    appears some time after ``wait_until_ready`` gives up, and an earlier
    attempt may have left a different one behind. Reading the error once after
    a short window makes the assertion a race: on a loaded host the thread may
    not have delivered a single request yet, and the error reads as ``None``
    while nothing is actually wrong. An error that never becomes ``expected``
    is still returned, so a publisher that records the wrong one fails the
    assertion as it did before.
    """

    deadline = time.monotonic() + 10.0
    while publisher.last_error != expected and time.monotonic() < deadline:
        time.sleep(0.01)
    return publisher.last_error


def test_publisher_startup_ack_and_mutation_push(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    guard_home = tmp_path / "guard-home"
    store = GuardStore(guard_home)
    master = b"k" * 32
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda *, create: (master, "master-id"))
    calls: list[bytes] = []

    def client_request(**kwargs: object) -> bytes:
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        assert (guard_home / "native-runtime" / "policy-verifier.key").is_file()
        calls.append(payload)
        return _ack(payload, guard_home=kwargs.get("guard_home"))

    publisher = NativePolicySnapshotPublisher(
        store=store,
        status_provider=_status,
        client_request=client_request,
        poll_interval_seconds=0.05,
    )
    publisher.start()
    try:
        assert publisher.wait_until_ready(time.monotonic() + 10.0)
        first = publisher.current_snapshot()
        assert first is not None
        assert len(calls) >= 1

        (guard_home / "config.toml").write_text('mode = "observe"\n', encoding="utf-8")
        notify_native_policy_mutation(guard_home)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            current = publisher.current_snapshot()
            if current is not None and current.get("mode") == "observe":
                break
            time.sleep(0.01)
        current = publisher.current_snapshot()
        assert current is not None and current["mode"] == "observe"
        assert isinstance(current["generation"], int) and isinstance(first["generation"], int)
        assert current["generation"] > first["generation"]
        assert len(calls) >= 2
    finally:
        publisher.close()


def test_publisher_does_not_ack_snapshot_after_concurrent_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard_home = tmp_path / "guard-home"
    store = GuardStore(guard_home)
    master = b"r" * 32
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda *, create: (master, "master-id"))
    entered = threading.Event()
    release = threading.Event()

    def client_request(**kwargs: object) -> bytes:
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        entered.set()
        assert release.wait(2.0)
        return _ack(payload, guard_home=kwargs.get("guard_home"))

    publisher = NativePolicySnapshotPublisher(
        store=store,
        status_provider=_status,
        client_request=client_request,
        poll_interval_seconds=0.05,
    )
    publisher._epoch = 1
    worker = threading.Thread(target=publisher._publish_once)
    worker.start()
    assert entered.wait(2.0)
    publisher.request_publish()
    release.set()
    worker.join(timeout=2.0)
    try:
        assert not publisher.is_ready()
    finally:
        publisher.close()


def test_publisher_repushes_after_resident_generation_change(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    store = GuardStore(guard_home)
    master = b"s" * 32
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda *, create: (master, "master-id"))
    calls: list[bytes] = []

    def client_request(**kwargs: object) -> bytes:
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        calls.append(payload)
        return _ack(payload, guard_home=kwargs.get("guard_home"))

    publisher = NativePolicySnapshotPublisher(
        store=store,
        status_provider=_status,
        client_request=client_request,
        poll_interval_seconds=0.05,
    )
    publisher.start()
    try:
        assert publisher.wait_until_ready(time.monotonic() + 10.0)
        assert len(calls) == 1
        # Reading the controls may already have started a real resident.
        restarted = (_resident_generation_for_home(guard_home) or 1) + 1
        resident_state = guard_home / "native-runtime" / "resident-v3-restarted"
        resident_state.mkdir(mode=0o700)
        (resident_state / f"generation-{restarted}.json").write_text("{}", encoding="utf-8")
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and len(calls) < 2:
            time.sleep(0.01)
        assert len(calls) >= 2
        assert publisher.wait_until_ready(time.monotonic() + 10.0)
    finally:
        publisher.close()


def test_publisher_does_not_republish_for_generation_created_by_own_ack(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    store = GuardStore(guard_home)
    master = b"v" * 32
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda *, create: (master, "master-id"))
    status = _status()
    resident_state = guard_home / "native-runtime" / f"resident-v3-{status.identity.sha256[:16]}"
    resident_state.parent.mkdir(mode=0o700, exist_ok=True)
    resident_state.mkdir(mode=0o700)
    calls: list[bytes] = []

    def client_request(**kwargs: object) -> bytes:
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        calls.append(payload)
        (resident_state / "generation-1.json").write_text("{}", encoding="utf-8")
        return _ack(payload, resident_generation=1)

    publisher = NativePolicySnapshotPublisher(
        store=store,
        status_provider=lambda: status,
        client_request=client_request,
        poll_interval_seconds=0.05,
    )
    publisher.start()
    try:
        assert publisher.wait_until_ready(time.monotonic() + 10.0), publisher.last_error
        time.sleep(0.2)
        assert len(calls) == 1
    finally:
        publisher.close()


def test_publisher_rejects_ack_after_resident_restart_before_barrier(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    store = GuardStore(guard_home)
    master = b"y" * 32
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda *, create: (master, "master-id"))
    status = _status()
    state = guard_home / "native-runtime" / f"resident-v3-{status.identity.sha256[:16]}"
    state.parent.mkdir(mode=0o700, exist_ok=True)
    state.mkdir(mode=0o700)
    original_generation = state / "generation-1.json"
    original_generation.write_text("{}", encoding="utf-8")

    def client_request(**kwargs: object) -> bytes:
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        return _ack(payload, resident_generation=1)

    publish = publisher_api._publish_snapshot_v3

    def replace_after_ack(**kwargs: Any) -> tuple[dict[str, object], int]:
        result = publish(**kwargs)
        original_generation.unlink()
        (state / "generation-2.json").write_text("{}", encoding="utf-8")
        return result

    monkeypatch.setattr(publisher_api, "_publish_snapshot_v3", replace_after_ack)
    publisher = NativePolicySnapshotPublisher(
        store=store,
        status_provider=lambda: status,
        client_request=client_request,
        poll_interval_seconds=0.05,
    )
    publisher._epoch = 1
    publisher._publish_once()
    try:
        assert not publisher.is_ready()
        assert publisher.current_snapshot() is None
        assert publisher.last_error == "native_policy_snapshot_resident_changed"
    finally:
        publisher.close()


def test_publisher_rejects_mutated_ack_without_opening_barrier(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    store = GuardStore(guard_home)
    master = b"t" * 32
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda *, create: (master, "master-id"))

    def client_request(**kwargs: object) -> bytes:
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        snapshot = json.loads(payload)["request"]["snapshot"]
        return json.dumps(
            {
                "status": "accepted",
                "generation": snapshot["generation"],
                "policy_digest": "c" * 64,
                "idempotent": False,
                "resident_generation": 1,
            }
        ).encode()

    publisher = NativePolicySnapshotPublisher(
        store=store,
        status_provider=_status,
        client_request=client_request,
        poll_interval_seconds=0.05,
    )
    publisher.start()
    try:
        assert not publisher.wait_until_ready(time.monotonic() + 0.5)
        assert _await_error(publisher, "native_policy_snapshot_ack_mismatch") == "native_policy_snapshot_ack_mismatch"
        assert not publisher.is_ready()
    finally:
        publisher.close()


def test_auto_hook_uses_barrier_without_loading_config_per_request(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import codex_plugin_scanner.guard.hook_review.hook_worker as hook_worker_module

    wait_deadlines: list[float] = []

    class _Publisher:
        def start(self) -> None:
            return

        def wait_until_ready(self, deadline_monotonic: float) -> bool:
            wait_deadlines.append(deadline_monotonic)
            return False

        def current_snapshot(self) -> None:
            return None

        def close(self) -> None:
            return

    monkeypatch.setattr(hook_worker_module, "get_native_policy_snapshot_publisher", lambda _store: _Publisher())
    assert not hasattr(hook_worker_module, "load_guard_config")
    monkeypatch.setattr(hook_worker_module, "review_raw_hook_native", lambda **_kwargs: None)

    worker = hook_worker_module.HookWorker(store=GuardStore(tmp_path / "guard-home"))
    started_at = time.monotonic()
    result = worker.review_http_payload(
        payload={"hook_event_name": "PreToolUse", "tool_input": {"command": "git push"}},
        params={},
        default_harness="codex",
        home_dir=tmp_path / "home",
        guard_home=tmp_path / "guard-home",
        workspace=tmp_path / "workspace",
    )
    assert result["reason_code"] == "native_pre_tool_unavailable"
    assert len(wait_deadlines) == 2
    assert 0 < wait_deadlines[0] - started_at <= hook_worker_module._NATIVE_POLICY_READY_TIMEOUT_SECONDS + 0.05


def test_prepare_workspace_policy_uses_bounded_first_workspace_handshake(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import codex_plugin_scanner.guard.hook_review.hook_worker as hook_worker_module

    registered: list[Path | None] = []
    wait_deadlines: list[float] = []

    class _Publisher:
        def start(self) -> None:
            return

        def register_workspace(self, workspace: Path | None, *, deadline: float | None = None) -> bool:
            registered.append(workspace)
            return True

        def workspace_registration_receipt(self, workspace: Path) -> dict[str, str] | None:
            return {"publisher": "a" * 32, "workspace": str(workspace)} if workspace in registered else None

        def wait_until_ready(self, deadline_monotonic: float) -> bool:
            wait_deadlines.append(deadline_monotonic)
            return True

        def current_snapshot_binding(self) -> dict[str, object]:
            return {
                "generation": 1,
                "policy_digest": "a" * 64,
                "runtime_identity": "b" * 64,
                "mode": "enforce",
            }

        def current_covered_workspace_binding(self, workspace: Path, **_options: object) -> dict[str, object] | None:
            return self.current_snapshot_binding() if workspace in registered and wait_deadlines else None

        def close(self) -> None:
            return

    monkeypatch.setattr(hook_worker_module, "get_native_policy_snapshot_publisher", lambda _store: _Publisher())

    worker = hook_worker_module.HookWorker(store=GuardStore(tmp_path / "guard-home"))
    workspace = tmp_path / "workspace"
    wait_deadlines.clear()
    started_at = time.monotonic()
    binding = worker.prepare_workspace_policy(workspace, deadline=started_at + 0.25)

    assert binding is not None
    assert registered == [workspace]
    assert wait_deadlines
    assert wait_deadlines[-1] <= started_at + 0.25


def test_prepare_workspace_policy_waits_publish_budget_without_caller_deadline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import codex_plugin_scanner.guard.hook_review.hook_worker as hook_worker_module

    wait_deadlines: list[float] = []
    registration_deadlines: list[float] = []

    class _Publisher:
        def start(self) -> None:
            return

        def register_workspace(self, workspace: Path | None, *, deadline: float | None = None) -> bool:
            del workspace
            if deadline is not None:
                registration_deadlines.append(deadline)
            return False

        def wait_until_ready(self, deadline_monotonic: float) -> bool:
            wait_deadlines.append(deadline_monotonic)
            return True

        def current_snapshot_binding(self) -> dict[str, object]:
            return {
                "generation": 1,
                "policy_digest": "a" * 64,
                "runtime_identity": "b" * 64,
                "mode": "enforce",
            }

        def current_covered_workspace_binding(self, _workspace: Path, **_options: object) -> dict[str, object] | None:
            return self.current_snapshot_binding() if wait_deadlines else None

        def close(self) -> None:
            return

    monkeypatch.setattr(hook_worker_module, "get_native_policy_snapshot_publisher", lambda _store: _Publisher())

    worker = hook_worker_module.HookWorker(store=GuardStore(tmp_path / "guard-home"))
    wait_deadlines.clear()
    started_at = time.monotonic()
    binding = worker.prepare_workspace_policy(tmp_path / "workspace")
    finished_at = time.monotonic()

    assert binding is not None
    assert wait_deadlines
    budget = hook_worker_module._NATIVE_POLICY_READY_TIMEOUT_SECONDS
    assert started_at + budget - 0.05 <= registration_deadlines[-1] <= finished_at + budget + 0.05
    assert wait_deadlines[-1] <= registration_deadlines[-1]


@pytest.mark.parametrize(
    "publisher_error", ["native_policy_snapshot_runtime_unavailable", RuntimeError("native error")]
)
def test_prepare_workspace_policy_skips_wait_after_publisher_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    publisher_error: object,
) -> None:
    import codex_plugin_scanner.guard.hook_review.hook_worker as hook_worker_module

    wait_deadlines: list[float] = []

    class _Publisher:
        last_error = publisher_error

        def start(self) -> None:
            return

        def register_workspace(self, workspace: Path | None, *, deadline: float | None = None) -> bool:
            del workspace
            return False

        def wait_until_ready(self, deadline_monotonic: float) -> bool:
            wait_deadlines.append(deadline_monotonic)
            return False

        def current_snapshot_binding(self) -> dict[str, object] | None:
            return None

        def close(self) -> None:
            return

    monkeypatch.setattr(hook_worker_module, "get_native_policy_snapshot_publisher", lambda _store: _Publisher())

    worker = hook_worker_module.HookWorker(store=GuardStore(tmp_path / "guard-home"))
    constructor_waits = len(wait_deadlines)
    binding = worker.prepare_workspace_policy(tmp_path / "workspace")

    assert binding is None
    assert constructor_waits == 1
    assert len(wait_deadlines) == 1


def test_prepare_workspace_policy_waits_for_transient_resident_restart_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import codex_plugin_scanner.guard.hook_review.hook_worker as hook_worker_module

    wait_deadlines: list[float] = []

    class _Publisher:
        last_error = "native_resident_restart_budget_busy"
        ready = False

        def start(self) -> None:
            return

        def register_workspace(self, workspace: Path | None, *, deadline: float | None = None) -> bool:
            del workspace
            return False

        def wait_until_ready(self, deadline_monotonic: float) -> bool:
            wait_deadlines.append(deadline_monotonic)
            self.ready = len(wait_deadlines) > 1
            return self.ready

        def current_snapshot_binding(self) -> dict[str, object] | None:
            if not self.ready:
                return None
            return {
                "generation": 2,
                "policy_digest": "a" * 64,
                "runtime_identity": "b" * 64,
                "mode": "enforce",
            }

        def close(self) -> None:
            return

    monkeypatch.setattr(hook_worker_module, "get_native_policy_snapshot_publisher", lambda _store: _Publisher())

    worker = hook_worker_module.HookWorker(store=GuardStore(tmp_path / "guard-home"))
    binding = worker.prepare_workspace_policy()

    assert binding is not None and binding["generation"] == 2
    assert len(wait_deadlines) == 2


def test_same_generation_retries_reuse_exact_signed_snapshot_bytes(
    tmp_path: Path,
) -> None:
    guard_home = tmp_path / "guard-home"
    guard_home.mkdir()
    master = b"u" * 32
    future_ms = int(time.time() * 1_000) + 60_000
    first = snapshot_module.native_policy_snapshot_v3(
        config=_config(),
        guard_home=guard_home,
        runtime_identity="a" * 64,
        rule_digest="b" * 64,
        policy_integrity_key=master,
        issued_at_ms=future_ms,
        expires_at_ms=future_ms + 60_000,
    )
    first_bytes = snapshot_bytes_v3(first)
    second = snapshot_module.native_policy_snapshot_v3(
        config=_config(),
        guard_home=guard_home,
        runtime_identity="a" * 64,
        rule_digest="b" * 64,
        policy_integrity_key=master,
        issued_at_ms=future_ms + 10_000,
        expires_at_ms=future_ms + 70_000,
    )
    cache_path = guard_home / "native-runtime" / NATIVE_POLICY_SNAPSHOT_CACHE_NAME
    assert second == first
    assert snapshot_bytes_v3(second) == first_bytes
    assert cache_path.read_bytes() == first_bytes
