"""Reconcile reads: a locked store republishes, and a pass shares one connection."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.native_policy_snapshot import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.native_policy_snapshot_direct_lane import _now_ms
from codex_plugin_scanner.guard.native_policy_snapshot_direct_lane_windows import _ACK_OWNER_FEATURE
from codex_plugin_scanner.guard.native_policy_snapshot_reconcile import reconcile_policy_inputs
from codex_plugin_scanner.guard.native_policy_snapshot_windows_atomic import PRIVATE_STATE_COMPARE_DELETE_FEATURE
from codex_plugin_scanner.guard.sqlite_connection_cache import close_idle_store_connections
from codex_plugin_scanner.guard.store import GuardStore

from .native_policy_snapshot_test_fixtures import _DeterministicClock


def _acked_publisher(tmp_path: Path, clock: _DeterministicClock, mode: str) -> NativePolicySnapshotPublisher:
    publisher = NativePolicySnapshotPublisher(
        store=GuardStore(tmp_path / "guard-home"),
        client_request=lambda **_kwargs: b"unused",
        poll_interval_seconds=0.01,
        wall_clock=clock.wall_time,
        monotonic_clock=clock.monotonic_time,
    )
    publisher._snapshot = {
        "mode": mode,
        "generation": 7,
        "config_digest": "a" * 64,
        "policy_digest": "b" * 64,
        "expires_at_ms": int(clock.wall * 1_000) + 60_000,
    }
    publisher._acked = True
    return publisher


def _publish_test_direct_lane_ack(publisher: NativePolicySnapshotPublisher) -> Path:
    """Give the synthetic ACK a real native-owned direct-lane file and lease."""
    snapshot = publisher._snapshot
    assert snapshot is not None and publisher._acked
    ack = publisher._direct_lane_ack_path()
    if os.name != "nt":
        ack.parent.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    publisher._publish_direct_lane_ack(
        snapshot, runtime_features=(PRIVATE_STATE_COMPARE_DELETE_FEATURE, _ACK_OWNER_FEATURE)
    )
    _assert_test_direct_lane_live(publisher, ack)
    return ack


def _assert_test_direct_lane_live(publisher: NativePolicySnapshotPublisher, ack: Path) -> None:
    snapshot = publisher._snapshot
    assert snapshot is not None and publisher._acked
    body = json.loads(ack.read_bytes())
    target = (snapshot["generation"], snapshot["policy_digest"])
    assert publisher._direct_lane_ack_target == publisher._direct_lane_written_target == target
    assert (body["generation"], body["policy_digest"]) == target
    assert publisher._direct_lane_lease_expires_at_ms == body["lease_expires_at_ms"] > _now_ms()


def _assert_test_direct_lane_withdrawn(publisher: NativePolicySnapshotPublisher, ack: Path) -> None:
    assert publisher._direct_lane_ack_target is None
    assert publisher._direct_lane_written_target is None
    assert publisher._direct_lane_lease_expires_at_ms == 0
    assert not ack.exists()


def _locked_store(**_kwargs: object) -> bool:
    raise sqlite3.OperationalError("locking protocol")


def test_unreadable_policy_input_withdraws_enforce_readiness_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _DeterministicClock()
    publisher = _acked_publisher(tmp_path, clock, "enforce")
    lane_closures: list[None] = []
    fingerprint = publisher._current_input_fingerprint()
    publisher._input_fingerprint = fingerprint
    monkeypatch.setattr(publisher, "_current_input_fingerprint", lambda: fingerprint)
    monkeypatch.setattr(publisher, "_policy_input_changed", lambda changed_paths=None: _locked_store())
    monkeypatch.setattr(publisher, "_close_direct_lane_ack", lambda: lane_closures.append(None))
    publisher._reconcile_due_monotonic = clock.monotonic
    try:
        reconcile_policy_inputs(publisher)

        assert not publisher.is_ready(), "an unreadable input may be a stricter policy"
        assert publisher._publish_event.is_set()
        assert len(lane_closures) == 1

        publisher._publish_event.clear()
        publisher._failure_count = 3
        retry_at = clock.monotonic + 30.0
        publisher._retry_not_before_monotonic = retry_at
        clock.monotonic += 1.5
        reconcile_policy_inputs(publisher)

        assert not publisher.is_ready()
        assert publisher._failure_count == 3, "a pending publish keeps its retry backoff"
        assert publisher._retry_not_before_monotonic == retry_at
        assert not publisher._publish_event.is_set()
        assert len(lane_closures) == 2
    finally:
        publisher.close()


def test_unreadable_fingerprint_keeps_the_last_known_inputs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _DeterministicClock()
    publisher = _acked_publisher(tmp_path, clock, "observe")
    previous = publisher._current_input_fingerprint()
    publisher._input_fingerprint = previous

    def unreadable_fingerprint() -> object:
        raise OSError("sharing violation")

    monkeypatch.setattr(publisher, "_current_input_fingerprint", unreadable_fingerprint)
    try:
        reconcile_policy_inputs(publisher)

        assert publisher._input_fingerprint == previous
        assert publisher._renewal_after_generation == 7, "Watch refreshes under its existing ACK"
        assert publisher._publish_event.is_set()
    finally:
        publisher.close()


def test_publisher_thread_survives_a_locked_store(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _DeterministicClock()
    publisher = _acked_publisher(tmp_path, clock, "enforce")
    attempts = 0
    retried = threading.Event()

    def locked_fingerprint() -> object:
        nonlocal attempts
        attempts += 1
        if attempts >= 3:
            retried.set()
        raise sqlite3.OperationalError("locking protocol")

    monkeypatch.setattr(publisher, "_provision_verifier_key", lambda: None)
    monkeypatch.setattr(publisher, "_publish_once", lambda **_kwargs: None)
    monkeypatch.setattr(publisher, "_current_input_fingerprint", locked_fingerprint)
    try:
        publisher.start()

        assert retried.wait(timeout=10.0), "the publisher must keep polling after a store error"
        assert publisher._thread is not None
        assert publisher._thread.is_alive()
        assert not publisher.is_ready()
    finally:
        publisher.close()


def test_periodic_recheck_reads_the_store_over_one_connection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _DeterministicClock()
    publisher = _acked_publisher(tmp_path, clock, "enforce")
    store = publisher.store
    store.get_runtime_state()
    fingerprint = publisher._current_input_fingerprint()
    publisher._input_fingerprint = fingerprint
    reads: list[None] = []

    def read_store(*_args: object, **_kwargs: object) -> bool:
        store.get_runtime_state()
        reads.append(None)
        return False

    monkeypatch.setattr(publisher, "_current_input_fingerprint", lambda: fingerprint)
    for name in (
        "_policy_input_changed",
        "_recheck_direct_lane_local_cli",
        "_recheck_direct_lane_review_facts",
        "_recheck_direct_lane_structured_output",
        "_recheck_direct_lane_mcp_relay",
        "_recheck_direct_lane_saved_state",
    ):
        monkeypatch.setattr(publisher, name, read_store)
    connects: list[None] = []
    connect = sqlite3.connect

    def counting_connect(*args: object, **kwargs: object) -> sqlite3.Connection:
        connects.append(None)
        return connect(*args, **kwargs)

    # Count from a cold start: a connection kept from setup would hide an
    # extra open.
    close_idle_store_connections()
    monkeypatch.setattr(sqlite3, "connect", counting_connect)
    publisher._reconcile_due_monotonic = clock.monotonic
    try:
        reconcile_policy_inputs(publisher)

        assert len(reads) == 6
        assert len(connects) == 1, "each read outside a scope opens a connection and parses the schema"
        assert publisher.is_ready()
    finally:
        publisher.close()
