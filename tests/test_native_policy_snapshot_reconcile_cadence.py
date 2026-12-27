"""The periodic recheck leaves the publisher thread idle after a slow pass."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.native_policy_snapshot import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.native_policy_snapshot_reconcile import reconcile_policy_inputs
from codex_plugin_scanner.guard.store import GuardStore

from .native_policy_snapshot_test_fixtures import _DeterministicClock

_RECHECKS = (
    "_recheck_direct_lane_local_cli",
    "_recheck_direct_lane_review_facts",
    "_recheck_direct_lane_structured_output",
    "_recheck_direct_lane_mcp_relay",
    "_recheck_direct_lane_saved_state",
)


def _acked_publisher(tmp_path: Path, clock: _DeterministicClock) -> NativePolicySnapshotPublisher:
    publisher = NativePolicySnapshotPublisher(
        store=GuardStore(tmp_path / "guard-home"),
        client_request=lambda **_kwargs: b"unused",
        poll_interval_seconds=0.01,
        wall_clock=clock.wall_time,
        monotonic_clock=clock.monotonic_time,
    )
    publisher._snapshot = {
        "mode": "enforce",
        "generation": 7,
        "config_digest": "a" * 64,
        "policy_digest": "b" * 64,
        "expires_at_ms": int(clock.wall * 1_000) + 60_000,
    }
    publisher._acked = True
    fingerprint = publisher._current_input_fingerprint()
    publisher._input_fingerprint = fingerprint
    publisher._current_input_fingerprint = lambda: fingerprint  # type: ignore[method-assign]
    return publisher


@pytest.mark.parametrize(
    ("pass_seconds", "expected_gap"),
    [
        # A fast host keeps the once-a-second cadence, timed from the pass start.
        (0.05, 0.95),
        # A slow pass, as on an emulated Windows host, idles twice its length.
        (1.2, 2.4),
        # A pathological pass idles at most four seconds.
        (3.0, 4.0),
    ],
)
def test_slow_periodic_recheck_leaves_the_thread_idle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    pass_seconds: float,
    expected_gap: float,
) -> None:
    clock = _DeterministicClock()
    publisher = _acked_publisher(tmp_path, clock)
    passes: list[None] = []

    def timed_policy_check(changed_paths: object = None) -> bool:
        passes.append(None)
        clock.monotonic += pass_seconds
        return False

    monkeypatch.setattr(publisher, "_policy_input_changed", timed_policy_check)
    for name in _RECHECKS:
        monkeypatch.setattr(publisher, name, lambda *_args, **_kwargs: None)
    publisher._reconcile_due_monotonic = clock.monotonic
    try:
        reconcile_policy_inputs(publisher)
        finished = clock.monotonic

        assert publisher._reconcile_due_monotonic == pytest.approx(finished + expected_gap, abs=1e-6)

        clock.monotonic = finished + expected_gap - 0.01
        reconcile_policy_inputs(publisher)
        assert len(passes) == 1, "no second pass before the idle gap ends"

        # The deadline is computed in floating point, so step to the exact
        # recorded value rather than a sum that may round below it.
        clock.monotonic = publisher._reconcile_due_monotonic
        reconcile_policy_inputs(publisher)
        assert len(passes) == 2
    finally:
        publisher.close()


def test_slow_unreadable_recheck_still_withdraws_readiness_and_backs_off(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _DeterministicClock()
    publisher = _acked_publisher(tmp_path, clock)

    def slow_locked_store(changed_paths: object = None) -> bool:
        clock.monotonic += 1.5
        raise sqlite3.OperationalError("locking protocol")

    monkeypatch.setattr(publisher, "_policy_input_changed", slow_locked_store)
    monkeypatch.setattr(publisher, "_close_direct_lane_ack", lambda: None)
    publisher._reconcile_due_monotonic = clock.monotonic
    try:
        reconcile_policy_inputs(publisher)

        assert not publisher.is_ready(), "an unreadable input may be a stricter policy"
        assert publisher._publish_event.is_set()
        assert publisher._reconcile_due_monotonic == pytest.approx(clock.monotonic + 3.0, abs=1e-6)
    finally:
        publisher.close()


def test_changed_input_file_rechecks_at_once_during_the_idle_gap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _DeterministicClock()
    publisher = _acked_publisher(tmp_path, clock)
    calls: list[object] = []

    def record_policy_check(changed_paths: object = None) -> bool:
        calls.append(changed_paths)
        return False

    monkeypatch.setattr(publisher, "_policy_input_changed", record_policy_check)
    previous_inputs, resident = publisher._input_fingerprint
    moved = ((*previous_inputs, ("policy.toml", (1, 2, 3, 4))), resident)
    monkeypatch.setattr(publisher, "_current_input_fingerprint", lambda: moved)
    publisher._reconcile_due_monotonic = clock.monotonic + 4.0
    try:
        reconcile_policy_inputs(publisher)

        assert calls == [{"policy.toml"}], "a file change is not held back by the idle gap"
    finally:
        publisher.close()


@pytest.mark.parametrize(("revision", "republished"), [(5, True), (-1, True), (4, False)])
def test_a_moved_command_line_rule_revision_queues_a_republish(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    revision: int,
    republished: bool,
) -> None:
    """A rule change only the database holds reopens the direct lane at once.

    Recording a local allow (an MCP server allowed in the approval center)
    moves the command-line rule revision. The database is a hint-only input,
    so without a queued republish the lane stays closed until the lease
    renews, and the MCP relay refuses calls as still warming. An unreadable
    revision does the same once. A closed lane is not compared again, so a
    store that stays silent cannot reset the retry backoff on every poll.
    """
    clock = _DeterministicClock()
    publisher = _acked_publisher(tmp_path, clock)
    for name in _RECHECKS[1:]:
        monkeypatch.setattr(publisher, name, lambda *_args, **_kwargs: None)
    monkeypatch.setattr(publisher, "_policy_input_changed", lambda changed_paths=None: False)
    monkeypatch.setattr(publisher, "_current_local_cli_revision", lambda: revision)
    publisher._direct_lane_ack_target = (7, "b" * 64)
    publisher._direct_lane_local_cli_revision = 4
    publisher._failure_count = 3
    publisher._reconcile_due_monotonic = clock.monotonic
    try:
        reconcile_policy_inputs(publisher)

        expected_target = (7, "b" * 64) if revision == 4 else None
        assert publisher._direct_lane_ack_target == expected_target
        assert publisher._publish_event.is_set() is republished
        assert (publisher._renewal_after_generation == 7) is republished
        assert (publisher._failure_count == 0) is republished

        if revision == -1:
            publisher._failure_count = 3
            publisher._reconcile_due_monotonic = clock.monotonic
            reconcile_policy_inputs(publisher)
            assert publisher._failure_count == 3
    finally:
        publisher.close()
