"""Queued Watch retirement exposes no stale binding while native cleanup waits."""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_policy_snapshot_reconcile as reconcile

from . import test_native_policy_snapshot_reconcile_contention as fixtures
from .native_policy_snapshot_test_fixtures import _DeterministicClock

_RUNTIME_UNAVAILABLE = "native_policy_snapshot_runtime_unavailable"


def test_queued_retirement_leaves_readers_free_to_wait_for_a_new_ack(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_hook_force: Path
) -> None:
    subject = fixtures._acked_publisher(tmp_path, _DeterministicClock(), "observe")
    monkeypatch.setattr(subject, "_monotonic_clock", time.monotonic)
    retry_at = time.monotonic() + 30.0
    subject._renewal_after_generation = 7
    subject._retry_not_before_monotonic = retry_at
    subject._failure_count = 3
    subject._last_error = _RUNTIME_UNAVAILABLE
    subject._renewal_due_monotonic = time.monotonic() + 20.0
    queued = reconcile._queued_watch_renewal(subject)
    assert queued is not None
    old_epoch = subject._epoch
    subject._policy_unread = True  # The periodic connection did not open.
    cleanup_entered, release_cleanup = threading.Event(), threading.Event()
    reader_done, waiter_waiting, waiter_done = threading.Event(), threading.Event(), threading.Event()
    publisher_attempted, publisher_admitted, allow_publish = threading.Event(), threading.Event(), threading.Event()
    errors: list[BaseException] = []
    results: list[bool] = []
    observations: list[tuple[object, bool, str | None]] = []
    threads: list[threading.Thread] = []

    def start(call) -> None:
        def run() -> None:
            try:
                call()
            except BaseException as error:
                errors.append(error)

        thread = threading.Thread(target=run)
        threads.append(thread)
        thread.start()

    try:
        ack = fixtures._publish_test_direct_lane_ack(subject)
        unlink = subject._unlink_direct_lane_ack
        wait = subject._condition.wait

        def slow_unlink(*args, **kwargs):
            # Stall only the first actual native retirement, under _ACK_LOCK.
            # On release the original native file operation still runs.
            if not cleanup_entered.is_set():
                cleanup_entered.set()
                assert release_cleanup.wait(10.0)
            return unlink(*args, **kwargs)

        def note_wait(timeout=None):
            waiter_waiting.set()
            return wait(timeout=timeout)

        monkeypatch.setattr(subject, "_unlink_direct_lane_ack", slow_unlink)
        monkeypatch.setattr(subject._condition, "wait", note_wait)

        def retire() -> None:
            assert reconcile._withdraw_keeping_queued_renewal(subject, queued)

        def read_binding() -> None:
            observations.append((subject.current_snapshot_binding(), subject.is_ready(), subject.last_error))
            reader_done.set()

        def wait_for_ack() -> None:
            results.append(subject.wait_until_ready(time.monotonic() + 10.0))
            waiter_done.set()

        def fresh_publication() -> None:
            # Same admission order as the real publisher. Model only a
            # synthetic newly committed snapshot, not compiling a policy.
            publisher_attempted.set()
            with subject._direct_evidence_publish_lock:
                publisher_admitted.set()
                assert allow_publish.wait(10.0)
                with subject._condition:
                    assert subject._epoch == old_epoch + 1
                    assert not subject._acked
                    assert subject._snapshot is not None
                    subject._snapshot = dict(subject._snapshot, generation=8, policy_digest="c" * 64)
                    subject._acked = True
                    fixtures._publish_test_direct_lane_ack(subject)
                    subject._condition.notify_all()

        fixtures._assert_test_direct_lane_live(subject, ack)
        start(retire)
        assert cleanup_entered.wait(10.0)
        assert ack.exists(), "the actual old file has not been retired yet"
        start(read_binding)
        assert reader_done.wait(2.0), "a slow ACK unlink must not hold the publisher condition"
        assert observations == [(None, False, None)]
        start(wait_for_ack)
        assert waiter_waiting.wait(2.0), "an old renewal error must not cut off the bounded wait"
        assert not waiter_done.is_set()
        start(fresh_publication)
        assert publisher_attempted.wait(2.0)
        # The retiring thread still holds the exact publication lock, so a
        # new generation cannot enter its commit while the old file is live.
        acquired = subject._direct_evidence_publish_lock.acquire(blocking=False)
        if acquired:
            subject._direct_evidence_publish_lock.release()
        assert not acquired
        assert not publisher_admitted.is_set()
        assert not subject._publish_event.is_set()

        release_cleanup.set()
        assert publisher_admitted.wait(10.0)
        fixtures._assert_test_direct_lane_withdrawn(subject, ack)
        assert subject._epoch == old_epoch + 1
        assert subject._renewal_after_generation == 7
        assert subject._retry_not_before_monotonic == retry_at
        assert subject._failure_count == 3
        assert subject._renewal_due_monotonic is None
        assert not subject._policy_unread
        assert subject._publish_event.is_set()
        assert not waiter_done.is_set()
        allow_publish.set()
        assert waiter_done.wait(10.0)
        assert results == [True]
        binding = subject.current_snapshot_binding()
        assert binding is not None and binding["generation"] == 8
        fixtures._assert_test_direct_lane_live(subject, ack)
    finally:
        release_cleanup.set()
        allow_publish.set()
        for thread in threads:
            thread.join(10.0)
        subject.close()
    assert all(not thread.is_alive() for thread in threads) and not errors


def test_queued_retirement_follows_an_in_flight_direct_renewal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_hook_force: Path
) -> None:
    from codex_plugin_scanner.guard.native_policy_snapshot_direct_lane import _now_ms

    subject = fixtures._acked_publisher(tmp_path, _DeterministicClock(), "observe")
    subject._renewal_after_generation = 7
    queued = reconcile._queued_watch_renewal(subject)
    assert queued is not None
    subject._policy_unread = True
    entered, release = threading.Event(), threading.Event()
    logical_withdrawal = threading.Event()
    errors: list[BaseException] = []
    threads: list[threading.Thread] = []

    def run(call) -> None:
        try:
            call()
        except BaseException as error:
            errors.append(error)

    try:
        ack = fixtures._publish_test_direct_lane_ack(subject)
        write = subject._write_direct_lane_ack_locked
        notify = subject._condition.notify_all

        def slow_write(*, unless_superseded=False):
            assert unless_superseded
            entered.set()
            assert release.wait(10.0)
            return write(unless_superseded=unless_superseded)

        def note_withdrawal() -> None:
            if not subject._acked:
                logical_withdrawal.set()
            notify()

        monkeypatch.setattr(subject, "_write_direct_lane_ack_locked", slow_write)
        monkeypatch.setattr(subject._condition, "notify_all", note_withdrawal)
        # The real file is still live. Make its local renewal timer due.
        subject._direct_lane_lease_expires_at_ms = _now_ms() + 1_000
        renewer = threading.Thread(target=run, args=(subject._renew_direct_lane_ack,))
        threads.append(renewer)
        renewer.start()
        assert entered.wait(10.0)

        def retire() -> None:
            assert reconcile._withdraw_keeping_queued_renewal(subject, queued)

        retiring = threading.Thread(target=run, args=(retire,))
        threads.append(retiring)
        retiring.start()
        # _ACK_LOCK is still held by the old renewal, but the daemon's
        # readiness must already be withdrawn. The file remains owned until
        # the native operation returns and the setter can retire it.
        assert logical_withdrawal.wait(2.0)
        assert subject.current_snapshot_binding() is None
        assert ack.exists()
        assert not subject._publish_event.is_set()
        release.set()
        renewer.join(10.0)
        retiring.join(10.0)
        assert not errors and not renewer.is_alive() and not retiring.is_alive()
        fixtures._assert_test_direct_lane_withdrawn(subject, ack)
        assert subject._publish_event.is_set()
    finally:
        release.set()
        for thread in threads:
            thread.join(10.0)
        subject.close()


@pytest.mark.parametrize(
    ("error", "change_retry", "expected"),
    [
        (_RUNTIME_UNAVAILABLE, False, None),
        (_RUNTIME_UNAVAILABLE, True, _RUNTIME_UNAVAILABLE),
        ("native_policy_snapshot_protocol_unsupported", False, "native_policy_snapshot_protocol_unsupported"),
        ("native_command_program_binding_mismatch", False, "native_command_program_binding_mismatch"),
    ],
)
def test_queued_retirement_clears_only_the_captured_retry_error(
    tmp_path: Path, error: str, change_retry: bool, expected: str | None
) -> None:
    clock = _DeterministicClock()
    subject = fixtures._acked_publisher(tmp_path, clock, "observe")
    try:
        subject._renewal_after_generation = 7
        subject._retry_not_before_monotonic = clock.monotonic + 30.0
        subject._failure_count = 3
        subject._last_error = error
        queued = reconcile._queued_watch_renewal(subject)
        assert queued is not None
        if change_retry:
            subject._retry_not_before_monotonic += 1.0
        retry_at = subject._retry_not_before_monotonic
        subject._policy_unread = True
        assert reconcile._withdraw_keeping_queued_renewal(subject, queued)
        assert subject.last_error == expected
        assert subject.current_snapshot_binding() is None
        assert subject._renewal_after_generation == 7
        assert subject._retry_not_before_monotonic == retry_at
        assert subject._failure_count == 3
    finally:
        subject.close()
