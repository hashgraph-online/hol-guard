"""The daemon publishes the policy-integrity state the store holds now.

The resident accepts a saved decision only while the published state equals
the stored row, and refuses an MCP relay binding without the exact-action
state. A fresh home has no row, and a policy write advances the generation
after refreshing it, so the publisher refreshes the row before binding it.
"""

from __future__ import annotations

import sqlite3
from contextlib import AbstractContextManager, nullcontext
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Protocol

import pytest

from codex_plugin_scanner.guard import native_policy_snapshot_direct_lane_saved as saved
from codex_plugin_scanner.guard import native_policy_snapshot_publisher as publisher_api
from codex_plugin_scanner.guard import store as guard_store_module
from codex_plugin_scanner.guard.advisory_lock_handoff import hold_advisory_file_lock
from codex_plugin_scanner.guard.models import PolicyDecision
from codex_plugin_scanner.guard.native_policy_snapshot_direct_lane import (
    direct_lane_integrity_key,
)
from codex_plugin_scanner.guard.native_policy_snapshot_publisher import (
    NativePolicySnapshotError,
    NativePolicySnapshotPublisher,
)
from codex_plugin_scanner.guard.store import GuardStore
from tests.direct_lane_saved_support import published_fields


@pytest.fixture(autouse=True)
def _daemon(monkeypatch: pytest.MonkeyPatch, install_fake_system_keyring, native_hook_force: Path) -> None:
    install_fake_system_keyring()
    monkeypatch.setattr(guard_store_module.sys, "platform", "linux", raising=False)
    monkeypatch.setattr(saved, "current_extension_control_binding_digest", lambda: "e" * 64)
    monkeypatch.setattr(saved, "os", SimpleNamespace(name="posix", environ={"HOME": "/home/dev", "PATH": "/usr/bin"}))


def _daemon_store(guard_home: Path) -> GuardStore:
    # As `daemon serve` opens it: never primed, never the system keyring.
    return GuardStore(guard_home, source="default", prime_policy_integrity=False, allow_system_keyring=False)


class _IntegrityStore(Protocol):
    guard_home: Path

    def _connect(self) -> AbstractContextManager[Any]: ...

    def _load_policy_integrity_state(self, connection: Any, /) -> object: ...


def _stored(store: _IntegrityStore) -> object:
    with store._connect() as connection:
        return store._load_policy_integrity_state(connection)


def _published(store: _IntegrityStore) -> dict[str, object]:
    saved.refresh_integrity_state(store)
    return published_fields(store)


def test_a_fresh_home_binds_the_state_its_store_writes(tmp_path: Path) -> None:
    store = _daemon_store(tmp_path / "guard-home")
    assert _stored(store) is None
    # The environment binds without the state: the resident needs it to resolve
    # a local CLI, and a saved decision still waits for the state and its key.
    unrefreshed = published_fields(store)
    assert unrefreshed == {"exact_action_environment": {"HOME": "/home/dev", "PATH": "/usr/bin"}}

    bound = _published(store)

    assert bound["exact_action_control_digest"] == "e" * 64
    assert bound["policy_integrity_state"] == _stored(store)
    assert _published(store) == bound
    # Without a key the state is degraded and no integrity key binds, so the
    # resident defers any saved row rather than deciding it
    # (mcp_relay_decide_saved_tests::an_unpublished_or_moved_integrity_state_defers).
    state = bound["policy_integrity_state"]
    assert isinstance(state, dict)
    assert state["mode"] == "degraded"
    assert state["degraded_reasons"]
    assert state["generation"] is None
    assert direct_lane_integrity_key(store) is None


@pytest.mark.usefixtures("simulated_native_posture_transport")
def test_a_key_the_context_mints_reaches_the_first_binding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Startup provisioning failed, so the publication context mints the key.
    # That moves the state without a database write; the first binding must
    # still carry the keyed state rather than the degraded one before it.
    store = _daemon_store(tmp_path / "guard-home")
    assert direct_lane_integrity_key(store) is None
    publisher = NativePolicySnapshotPublisher(store=store)
    contexts: list[object] = []
    bindings: list[object] = []

    def context(*, workspaces: object = None) -> tuple[object, ...]:
        material = store._policy_integrity_secret_material(create=True)
        contexts.append(material)
        return (SimpleNamespace(path=tmp_path / "runtime"), SimpleNamespace(features=()), material[0], {}, {}, None)

    def publish(**kwargs: object) -> None:
        # The patch is module-wide, so a publisher thread an earlier test on
        # this worker left running can reach it too. Count only this one.
        if kwargs.get("publisher") is publisher:
            bindings.append(kwargs["direct_lane"])
        raise NativePolicySnapshotError("captured")

    publisher._compiled_watch_ends = (None, {})
    monkeypatch.setattr(publisher, "_publication_context", context)
    monkeypatch.setattr(publisher_api, "_publish_snapshot_v3", publish)
    try:
        publisher._publish_once()
    finally:
        publisher.close()

    assert len(contexts) == 2
    assert len(bindings) == 1
    binding = bindings[0]
    assert isinstance(binding, dict)
    state = binding["policy_integrity_state"]
    assert state == _stored(store)
    assert isinstance(state, dict) and state["key_id"] is not None


def _save_decision(store: GuardStore) -> int:
    """Save one local decision from another store; return the generation it signed."""

    writer = GuardStore(store.guard_home, prime_policy_integrity=False)
    writer.upsert_policy(
        PolicyDecision(
            harness="codex",
            scope="artifact",
            action="allow",
            artifact_id="codex:project:workspace-skill",
            artifact_hash="hash-123",
            reason="reviewed",
            source="local",
        ),
        "2026-06-14T00:00:00Z",
    )
    with sqlite3.connect(store.path) as connection:
        (signed_generation,) = connection.execute("select integrity_generation from policy_decisions").fetchone()
    return int(signed_generation)


@pytest.mark.parametrize("commit_rows", [False, True])
def test_refresh_defers_generation_recovery_while_a_writer_holds_the_lock(tmp_path: Path, commit_rows: bool) -> None:
    store = _daemon_store(tmp_path / "guard-home")
    generation = _save_decision(store)
    saved.refresh_integrity_state(store)
    previous = store._read_policy_integrity_control_state_uncached()
    published = _stored(store)
    assert previous is not None and previous["generation"] == generation
    assert isinstance(published, dict) and published["generation"] == generation
    pending = {**previous, "pending_generation": generation + 1}
    marker = {**published, "pending_generation": generation + 1}

    with hold_advisory_file_lock(
        path=store.guard_home / "policy-integrity-generation.lock",
        timeout_seconds=0,
        poll_seconds=0,
        timeout_message="Test writer could not reserve the generation",
    ):
        assert store._store_policy_integrity_control_state(pending)
        with store._connect() as connection:
            store._store_policy_integrity_state(connection, marker, now="2026-06-14T00:00:01Z")
            if commit_rows:
                key, key_id = store._policy_integrity_secret_material(create=False)
                assert key is not None and key_id is not None
                store._advance_policy_integrity_generation(
                    connection,
                    now="2026-06-14T00:00:01Z",
                    key=key,
                    key_id=key_id,
                    trusted_state=previous,
                )

        item = store.list_policy_decisions()[0]
        assert item["integrity_status"] == "degraded_mode"
        decision_id = item["decision_id"]
        assert isinstance(decision_id, int)
        decision = store.get_policy_decision(decision_id)
        assert decision is not None and decision["integrity_status"] == "degraded_mode"
        assert store._read_policy_integrity_control_state_uncached() == pending
        GuardStore(store.guard_home)
        assert store._read_policy_integrity_control_state_uncached() == pending
        assert _stored(store) == marker

    assert store.list_policy_decisions()[0]["integrity_status"] == "valid"
    final_generation = generation + int(commit_rows)
    assert store._read_policy_integrity_control_state_uncached() == {**previous, "generation": final_generation}
    assert _stored(store) == {**published, "generation": final_generation}


def test_a_policy_write_republishes_the_state_it_leaves(tmp_path: Path) -> None:
    store = _daemon_store(tmp_path / "guard-home")
    before = _published(store)["policy_integrity_state"]
    signed_generation = _save_decision(store)

    after = _published(store)["policy_integrity_state"]

    # The resident refuses the earlier binding, whose state no longer matches
    # the row, and verifies rows against the generation it now carries.
    assert isinstance(after, dict)
    assert after != before
    assert after == _stored(store)
    assert after["mode"] == "protected"
    assert after["generation"] == signed_generation


_REFRESH = saved._refresh_integrity_state


class _Lane(saved.NativePolicySnapshotSavedStateMixin):
    """The publisher surface the reconcile recheck uses."""

    def __init__(self, store: _IntegrityStore) -> None:
        self.store = store
        self.guard_home = Path(store.guard_home)
        self._direct_lane_ack_target: tuple[int, str] | None = (1, "ack")
        self.rebinds = 0
        self._bind_relay_and_saved_state(_published(store))

    def _bind_mcp_relay_view(self, binding: object) -> None:
        return None

    def _rebind_direct_lane(self) -> None:
        # The republish binds the state the store holds.
        self.rebinds += 1
        self._bind_relay_and_saved_state(published_fields(self.store))


def _counted_refreshes(monkeypatch: pytest.MonkeyPatch) -> list[object]:
    calls: list[object] = []

    def refresh(store: object) -> bool | None:
        calls.append(store)
        return _REFRESH(store)

    monkeypatch.setattr(saved, "_refresh_integrity_state", refresh)
    return calls


def test_a_saved_decision_rebinds_the_lane_from_the_reconcile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A saved decision leaves the effective policy unchanged, so it queues no
    # republish; only this recheck carries the state it leaves to the lane.
    store = _daemon_store(tmp_path / "guard-home")
    lane = _Lane(store)
    lane._recheck_direct_lane_saved_state()
    assert lane.rebinds == 0

    signed_generation = _save_decision(store)
    lane._recheck_direct_lane_saved_state()
    assert lane.rebinds == 1
    stored = _stored(store)
    assert isinstance(stored, dict)
    assert stored["mode"] == "protected"
    assert stored["generation"] == signed_generation
    assert lane._direct_lane_integrity_state == stored

    # A refresh that wrote the row costs one more refresh, which writes
    # nothing. What matters is that the refreshes stop: the stamp also moves
    # when SQLite checkpoints the write-ahead log, so how many of them the
    # first write costs is not the lane's to decide.
    refreshes = _counted_refreshes(monkeypatch)
    for _ in range(4):
        lane._recheck_direct_lane_saved_state()
    settled = len(refreshes)
    assert settled <= 2
    lane._recheck_direct_lane_saved_state()
    assert (lane.rebinds, len(refreshes)) == (1, settled)

    # A closed lane has nothing to rebind.
    lane._direct_lane_ack_target = None
    _save_decision(store)
    lane._recheck_direct_lane_saved_state()
    assert (lane.rebinds, len(refreshes)) == (1, settled)


def test_a_write_after_the_refresh_is_refreshed_on_the_next_reconcile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _daemon_store(tmp_path / "guard-home")
    lane = _Lane(store)
    lane._recheck_direct_lane_saved_state()
    late: list[int] = []

    def refresh_then_write(target: object) -> bool | None:
        result = _REFRESH(target)
        if target is store and not late:
            late.append(_save_decision(store))
        return result

    monkeypatch.setattr(saved, "_refresh_integrity_state", refresh_then_write)
    first = _save_decision(store)
    lane._recheck_direct_lane_saved_state()
    assert lane.rebinds == 1
    assert late and late[0] != first
    bound = lane._direct_lane_integrity_state
    assert isinstance(bound, dict) and bound["generation"] == first

    # The second write landed after the refresh: the next reconcile refreshes
    # again and binds the generation it signed.
    lane._recheck_direct_lane_saved_state()
    assert lane.rebinds == 2
    stored = _stored(store)
    assert isinstance(stored, dict) and stored["generation"] == late[0]
    assert lane._direct_lane_integrity_state == stored


@pytest.mark.parametrize("generation", [1, 2])
@pytest.mark.parametrize("error", [OSError("gone"), sqlite3.OperationalError("locked"), RuntimeError("resident")])
def test_a_failed_refresh_retries_without_another_database_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, generation: int, error: Exception
) -> None:
    # Exercise only publisher bookkeeping, without a native signer or daemon.
    class _Store:
        guard_home = tmp_path
        generation = 1
        calls = 0
        fail = False

        def __init__(self):
            self.state = {
                "backend": "test",
                "cutover_complete": True,
                "degraded_reasons": [],
                "enforcement": "required",
                "generation": 1,
                "key_id": "test-key",
                "mode": "protected",
            }

        def _connect(self):
            return nullcontext(None)

        def _load_policy_integrity_state(self, connection):
            return dict(self.state)

        def _refresh_policy_integrity_state(self, connection, *, now, create_key):
            self.calls += 1
            if self.fail:
                self.fail = False
                raise error
            self.state = {**self.state, "generation": self.generation}

    store = _Store()
    lane = _Lane(store)
    before = _stored(store)
    store.generation = generation
    store.calls = 0
    store.fail = True
    monkeypatch.setattr(saved, "_database_stamp", lambda _home: ((1, 1), None))
    lane._recheck_direct_lane_saved_state()
    assert store.calls == 1
    assert _stored(store) == before
    assert lane.rebinds == 0

    lane._recheck_direct_lane_saved_state()
    assert store.calls == 2
    stored = _stored(store)
    assert isinstance(stored, dict) and stored["generation"] == generation
    assert lane.rebinds == (generation != 1)

    # A successful unchanged refresh still settles at this stamp.
    lane._recheck_direct_lane_saved_state()
    assert store.calls == 2


@pytest.mark.parametrize("error", [OSError("gone"), sqlite3.OperationalError("locked"), RuntimeError("resident")])
def test_a_refresh_that_fails_leaves_the_row_alone(error: Exception) -> None:
    class _Failing:
        def _connect(self):
            raise error

        def _refresh_policy_integrity_state(self, connection: object, *, now: str, create_key: bool) -> None:
            raise AssertionError("never reached")

        def _load_policy_integrity_state(self, connection: object) -> None:
            raise AssertionError("never reached")

    assert saved.refresh_integrity_state(_Failing()) is False
    assert saved.refresh_integrity_state(object()) is False
