"""A failed periodic scope cannot keep Watch, even after an earlier comparison."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import config
from codex_plugin_scanner.guard import native_policy_snapshot_reconcile as reconcile

from . import test_native_policy_snapshot_reconcile_contention as reconcile_fixtures
from .native_policy_snapshot_test_fixtures import _DeterministicClock
from .test_native_policy_snapshot_reconcile_contention import _acked_publisher
from .test_native_policy_snapshot_reconcile_reread import _captured_timers


@pytest.mark.parametrize("invalidate", ["none", "epoch", "snapshot", "renewal", "no-comparison"])
def test_unread_periodic_scope_preserves_only_same_verified_queued_work(
    tmp_path, monkeypatch, invalidate, native_hook_force: Path
) -> None:
    _scope_failure_after_comparison(tmp_path, monkeypatch, invalidate=invalidate, change_posture=False)


def test_posture_change_after_verified_comparison_does_not_keep_watch(
    tmp_path, monkeypatch, native_hook_force: Path
) -> None:
    _scope_failure_after_comparison(tmp_path, monkeypatch, invalidate="none", change_posture=True)


def _scope_failure_after_comparison(tmp_path, monkeypatch, *, invalidate: str, change_posture: bool) -> None:
    clock = _DeterministicClock()
    subject = _acked_publisher(tmp_path, clock, "observe")
    try:
        if change_posture:
            # A separate process does not run this publisher's local notify.
            monkeypatch.setattr(config, "notify_native_policy_mutation", lambda _home: None)
            assert config.update_guard_settings(
                subject.guard_home, {"protection_posture": "watch"}, skip_approval_gate=True
            ).protection_posture == "watch"
        ack = reconcile_fixtures._publish_test_direct_lane_ack(subject)
        real_sample = subject._current_input_fingerprint
        before = real_sample()
        subject._input_fingerprint = before
        path = str(subject.guard_home / "guard.db-wal")
        moved = (
            (*((name, stat) for name, stat in before[0] if name != path), (path, (9, 9, 9, 9))),
            before[1],
        )
        monkeypatch.setattr(
            subject, "_current_input_fingerprint", lambda: before if invalidate == "no-comparison" else moved
        )
        subject._reconcile_due_monotonic = 0.0
        subject._renewal_after_generation = 7
        retry_at = clock.monotonic + 30.0
        subject._retry_not_before_monotonic = retry_at
        subject._failure_count = 3
        subject._renewal_due_monotonic = clock.monotonic + 20.0
        subject._published_policy_fingerprint = ("a" * 64, "observe", "control")
        subject._observed_policy_fingerprint = None
        compared: list[None] = []

        def compile_policy(**_kwargs: object) -> tuple[dict[str, object], str]:
            compared.append(None)
            return {"mode": "observe"}, "a" * 64

        monkeypatch.setattr(subject, "_compiled_effective_policy", compile_policy)
        monkeypatch.setattr(subject, "_compiled_business_source", lambda: None)
        monkeypatch.setattr(subject, "_compiled_command_extensions", lambda: None)
        monkeypatch.setattr(subject, "_source_control_fingerprint", lambda *_args: "control")
        monkeypatch.setattr(reconcile, "threading", SimpleNamespace(Timer=threading.Timer))
        callbacks = _captured_timers(monkeypatch)
        old_epoch = subject._epoch
        lane_closed: list[None] = []
        close_lane = subject._close_direct_lane_ack
        repeat_failure = False

        def close_and_record() -> None:
            close_lane()
            lane_closed.append(None)

        monkeypatch.setattr(subject, "_close_direct_lane_ack", close_and_record)

        @contextmanager
        def unread_scope() -> Iterator[None]:
            if repeat_failure:
                raise sqlite3.OperationalError("database is locked")
            if subject._acked:
                if invalidate != "no-comparison":
                    assert compared == [None]
                    assert subject._observed_policy_fingerprint == subject._published_policy_fingerprint
                else:
                    assert compared == []
                assert not subject._policy_unread
                reconcile_fixtures._assert_test_direct_lane_live(subject, ack)
                if change_posture:
                    assert config.update_guard_settings(
                        subject.guard_home, {"protection_posture": "protected"}, skip_approval_gate=True
                    ).protection_posture == "protected"
                    assert real_sample()[0] != before[0]
                with subject._condition:
                    if invalidate == "epoch":
                        subject._epoch += 1
                    if invalidate == "snapshot":
                        assert subject._snapshot is not None
                        subject._snapshot = dict(subject._snapshot)
                    if invalidate == "renewal":
                        subject._renewal_after_generation = 8
                raise sqlite3.OperationalError("database is locked")
            yield

        monkeypatch.setattr(subject.store, "connection_scope", unread_scope)
        reconcile.reconcile_policy_inputs(subject)

        # The successful earlier comparison is not proof after the failure.
        # Watch is withdrawn in every case, including a real posture write.
        assert subject.current_snapshot_binding() is None
        reconcile_fixtures._assert_test_direct_lane_withdrawn(subject, ack)
        assert subject._epoch > old_epoch
        assert callbacks == []
        assert subject._publish_event.is_set()
        assert lane_closed == [None]
        if invalidate == "none":
            assert subject._renewal_after_generation == 7
            assert subject._retry_not_before_monotonic == retry_at
            assert subject._failure_count == 3
            assert subject._renewal_due_monotonic is None
        else:
            assert subject._renewal_after_generation is None
            assert subject._retry_not_before_monotonic is None
            assert subject._failure_count == 0

        epoch = subject._epoch
        renewal = subject._renewal_after_generation
        retry = subject._retry_not_before_monotonic
        failures = subject._failure_count
        repeat_failure = True
        subject._reconcile_due_monotonic = 0.0
        try:
            reconcile.reconcile_policy_inputs(subject)
        finally:
            repeat_failure = False
        assert subject.current_snapshot_binding() is None
        reconcile_fixtures._assert_test_direct_lane_withdrawn(subject, ack)
        assert subject._epoch == epoch
        assert subject._renewal_after_generation == renewal
        assert subject._retry_not_before_monotonic == retry
        assert subject._failure_count == failures
        assert lane_closed == [None, None] and callbacks == []
    finally:
        subject.close()
