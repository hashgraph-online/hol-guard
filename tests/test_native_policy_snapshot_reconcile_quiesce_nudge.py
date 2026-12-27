"""Unread Watch retirement never waits for an evidence flush or strands a hook."""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_policy_snapshot_publication as publication
from codex_plugin_scanner.guard import native_policy_snapshot_reconcile as reconcile
from codex_plugin_scanner.guard.native_policy_snapshot_resident_recovery import RESIDENT_NUDGE_MIN_INTERVAL_SECONDS

from . import test_native_policy_snapshot_reconcile_contention as fixtures
from .native_policy_snapshot_test_fixtures import _DeterministicClock

_RUNTIME_UNAVAILABLE = "native_policy_snapshot_runtime_unavailable"


@pytest.mark.parametrize("block_retirement", [False, True])
def test_queued_retirement_during_evidence_quiesce(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_hook_force: Path, block_retirement: bool
) -> None:
    clock = _DeterministicClock()
    subject = fixtures._acked_publisher(tmp_path, clock, "observe")
    initial_retry = clock.monotonic + 5.0
    subject._renewal_after_generation = 7
    subject._retry_not_before_monotonic = initial_retry
    subject._failure_count = 3
    subject._last_error = _RUNTIME_UNAVAILABLE
    subject._last_attempt_monotonic = clock.monotonic - 1.0
    queued = reconcile._queued_watch_renewal(subject)
    assert queued is not None
    original_snapshot = subject._snapshot
    stop_entered, stop_release, stop_done = threading.Event(), threading.Event(), threading.Event()
    unlink_entered, unlink_release, retirement_done = threading.Event(), threading.Event(), threading.Event()
    publish_done = threading.Event()
    errors: list[BaseException] = []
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
        unlink_calls = 0

        def controlled_unlink(*args, **kwargs):
            nonlocal unlink_calls
            unlink_calls += 1
            if unlink_calls == 1 and os.name != "nt":
                # POSIX drain shutdown can carry on after an unconfirmed
                # delete. Leave the actual owned file for the next retirement.
                return False
            if unlink_calls == 2 and block_retirement:
                unlink_entered.set()
                assert unlink_release.wait(10.0)
            return unlink(*args, **kwargs)

        def stop(*, timeout_seconds: float) -> bool:
            assert timeout_seconds > 0
            stop_entered.set()
            return stop_release.wait(timeout_seconds)

        def quiesce() -> None:
            assert subject.quiesce_direct_evidence(stop, deadline_monotonic=time.monotonic() + 15.0)
            stop_done.set()

        def retire() -> None:
            subject._policy_unread = True
            assert reconcile._withdraw_keeping_queued_renewal(subject, queued)
            retirement_done.set()

        def must_not_prepare(_store):
            raise AssertionError("a publication admitted during retirement must not prepare inputs")

        def try_publish() -> None:
            # Call the actual publication admission with its usual lock,
            # after the quiescing drain has released it but before unlink.
            with subject._direct_evidence_publish_lock:
                subject._publish_and_record_consumer(renew_after_generation=7)
            publish_done.set()

        monkeypatch.setattr(subject, "_unlink_direct_lane_ack", controlled_unlink)
        monkeypatch.setattr(publication, "refresh_integrity_state", must_not_prepare)
        start(quiesce)
        assert stop_entered.wait(10.0), "the real quiesce path must hold the publication lock"
        assert subject._acked and subject.current_snapshot_binding() is not None
        acquired = subject._direct_evidence_publish_lock.acquire(blocking=False)
        if acquired:
            subject._direct_evidence_publish_lock.release()
        assert not acquired
        assert ack.exists() == (os.name != "nt")

        start(retire)
        if block_retirement:
            assert unlink_entered.wait(2.0), "retirement must not wait for evidence flushing"
            assert subject.current_snapshot_binding() is None
            assert not subject.is_ready()
            assert subject._queued_watch_retirement_epoch == subject._epoch
            assert not subject._publish_event.is_set()
            # The exact cleared renewal failure may now be nudged, including
            # during cleanup. Its wake is deferred until the retirement ends.
            assert subject.nudge_retry()
            assert subject._retry_not_before_monotonic == clock.monotonic
            assert not subject.nudge_retry()
            assert not subject._publish_event.is_set()
            stop_release.set()
            assert stop_done.wait(10.0)
            start(try_publish)
            assert publish_done.wait(2.0), "the real publication admission must refuse the pending retirement"
            assert subject._snapshot is original_snapshot and subject.current_snapshot_binding() is None
            assert not subject._publish_event.is_set()
            unlink_release.set()
        else:
            assert retirement_done.wait(2.0), "old owned ACK must retire even while evidence flush holds the lock"
            assert not stop_done.is_set()
            assert subject._retry_not_before_monotonic == initial_retry
            assert subject.nudge_retry()
            stop_release.set()

        assert retirement_done.wait(10.0)
        assert stop_done.wait(10.0)
        fixtures._assert_test_direct_lane_withdrawn(subject, ack)
        assert subject._snapshot is original_snapshot and subject.current_snapshot_binding() is None
        assert subject._queued_watch_retirement_epoch is None
        assert subject._queued_unread_retry is None
        assert subject._renewal_after_generation == 7 and subject._failure_count == 3
        assert subject._retry_not_before_monotonic == clock.monotonic
        assert subject._publish_event.is_set()
        assert not subject.wait_until_ready(clock.monotonic)
    finally:
        stop_release.set()
        unlink_release.set()
        for thread in threads:
            thread.join(10.0)
        subject.close()
    assert not errors and all(not thread.is_alive() for thread in threads)


def _retire_failed_renewal(subject, clock: _DeterministicClock) -> None:
    subject._renewal_after_generation = 7
    subject._retry_not_before_monotonic = clock.monotonic + 5.0
    subject._failure_count = 3
    subject._last_error = _RUNTIME_UNAVAILABLE
    queued = reconcile._queued_watch_renewal(subject)
    assert queued is not None
    subject._policy_unread = True
    assert reconcile._withdraw_keeping_queued_renewal(subject, queued)


def test_unread_queued_nudge_keeps_backoff_until_an_eligible_waiter(tmp_path: Path) -> None:
    clock = _DeterministicClock()
    subject = fixtures._acked_publisher(tmp_path, clock, "observe")
    try:
        _retire_failed_renewal(subject, clock)
        retry_at = subject._retry_not_before_monotonic
        subject._publish_event.clear()
        subject._last_attempt_monotonic = clock.monotonic
        assert not subject.nudge_retry(), "the existing hook nudge interval still limits recovery"
        assert subject._retry_not_before_monotonic == retry_at
        assert not subject._publish_event.is_set()
        clock.monotonic += RESIDENT_NUDGE_MIN_INTERVAL_SECONDS
        assert subject.nudge_retry()
        assert subject._retry_not_before_monotonic == clock.monotonic
        assert subject._publish_event.is_set()
        assert subject._failure_count == 3 and subject._queued_unread_retry is None
        subject._publish_event.clear()
        assert not subject.nudge_retry() and not subject._publish_event.is_set()
        assert not subject.wait_until_ready(clock.monotonic)
    finally:
        subject.close()


@pytest.mark.parametrize("invalidate", ["epoch", "generation", "failure", "retry", "persistent", "initial"])
def test_unread_queued_nudge_rejects_stale_or_absent_marker(tmp_path: Path, invalidate: str) -> None:
    clock = _DeterministicClock()
    subject = fixtures._acked_publisher(tmp_path, clock, "observe")
    try:
        if invalidate == "initial":
            # A normal first attempt with no error is not a deferred renewal.
            subject.request_publish()
        else:
            _retire_failed_renewal(subject, clock)
            if invalidate == "epoch":
                subject._epoch += 1
            if invalidate == "generation":
                subject._renewal_after_generation = 8
            if invalidate == "failure":
                subject._failure_count += 1
            if invalidate == "retry":
                assert subject._retry_not_before_monotonic is not None
                subject._retry_not_before_monotonic += 1.0
            if invalidate == "persistent":
                subject._last_error = "native_command_program_binding_mismatch"
        retry_at = subject._retry_not_before_monotonic
        subject._publish_event.clear()
        assert not subject.nudge_retry()
        assert subject._retry_not_before_monotonic == retry_at
        assert not subject._publish_event.is_set()
    finally:
        subject.close()


@pytest.mark.skipif(os.name == "nt", reason="POSIX drain can proceed after an unconfirmed ACK withdrawal")
@pytest.mark.parametrize("attempted", [False, True])
@pytest.mark.parametrize("confirmed", [False, True])
def test_real_shutdown_reads_consumer_during_ack_io(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_hook_force: Path, attempted: bool, confirmed: bool
) -> None:
    """The actual final poll must not wait on the native ACK file operation."""
    import json
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_policy_snapshot_direct_lane as lane, resident_evidence_drain
    from tests.resident_evidence_drain_support import _batch, _host

    clock = _DeterministicClock()
    subject = fixtures._acked_publisher(tmp_path, clock, "observe")
    subject._renewal_after_generation = 7
    queued = reconcile._queued_watch_renewal(subject)
    assert queued is not None
    snapshot = subject._snapshot
    assert snapshot is not None
    accepted, candidate = "a" * 32, "b" * 32
    consumer = (17, accepted)
    subject.enable_direct_evidence_drain(True, native_consumer=True)
    subject._record_direct_evidence_consumer(consumer)
    ack = subject._direct_lane_ack_path()
    ack.parent.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    subject._publish_direct_lane_ack(snapshot, evidence_drain=True, consumer=consumer)
    assert subject._direct_lane_written_target == (7, snapshot["policy_digest"], accepted)
    assert subject._direct_lane_lease_expires_at_ms > lane._now_ms()
    assert json.loads(ack.read_bytes())["evidence_consumer"] == accepted
    if attempted:
        subject._record_direct_evidence_consumer_attempt(candidate, resident_generation=17)

    stop_entered, unlink_entered, unlink_release = threading.Event(), threading.Event(), threading.Event()
    poll_entered, reply_release, retirement_done = threading.Event(), threading.Event(), threading.Event()
    calls: list[dict[str, object]] = []
    results: list[bool] = []
    errors: list[BaseException] = []
    retire_native = lane.retire_posix_ack_natively
    retire_calls = 0
    drain_clock = [0.0]

    def retire_ack(*args, **kwargs):
        nonlocal retire_calls
        retire_calls += 1
        if retire_calls == 1:
            # An unconfirmed first withdrawal must retain this actual file.
            return False
        if retire_calls == 2:
            unlink_entered.set()
            assert unlink_release.wait(10.0)
        return retire_native(*args, **kwargs)

    def sleep(seconds: float) -> None:
        drain_clock[0] += seconds

    def client(*, payload: bytes, deadline_monotonic: float, **_kwargs: object) -> bytes:
        calls.append(json.loads(payload)["request"]["batch"])
        poll_entered.set()
        assert reply_release.wait(10.0)
        assert deadline_monotonic == 1.0
        if not confirmed:
            # The original finite budget expires without quiescence proof.
            drain_clock[0] = 1.0
        return _batch(
            record_count=0,
            pages=0,
            consumer={"quiesced": confirmed, "totals": {"pages": 2, "records": 5, "failures": 0}},
        )

    host = _host(tmp_path)
    host.policy_snapshot_publisher = subject
    executable = tmp_path / "synthetic-runtime"
    subject._last_runtime_status = SimpleNamespace(
        identity=SimpleNamespace(path=executable),
        capabilities=SimpleNamespace(features=[resident_evidence_drain.EVIDENCE_CONSUMER_FEATURE]),
    )
    drain = resident_evidence_drain.ResidentEvidenceDrain(host, transport=lambda: (executable, client))

    def stop(*, timeout_seconds: float) -> bool:
        stop_entered.set()
        assert unlink_entered.wait(10.0)
        # Model the existing one-second shutdown budget without sleeping on
        # CI scheduling. The real stop and final batch path still run.
        assert timeout_seconds >= 1.0
        return drain.stop(timeout_seconds=1.0)

    def quiesce() -> None:
        results.append(subject.quiesce_direct_evidence(stop, deadline_monotonic=time.monotonic() + 15.0))

    def retire() -> None:
        subject._policy_unread = True
        assert reconcile._withdraw_keeping_queued_renewal(subject, queued)
        retirement_done.set()

    def start(call) -> threading.Thread:
        def run() -> None:
            try:
                call()
            except BaseException as error:
                errors.append(error)

        thread = threading.Thread(target=run)
        thread.start()
        return thread

    threads: list[threading.Thread] = []
    try:
        monkeypatch.setattr(lane, "retire_posix_ack_natively", retire_ack)
        monkeypatch.setattr(
            resident_evidence_drain, "time", SimpleNamespace(monotonic=lambda: drain_clock[0], sleep=sleep)
        )
        threads.append(start(quiesce))
        assert stop_entered.wait(10.0) and ack.exists()
        threads.append(start(retire))
        assert unlink_entered.wait(10.0)
        assert not subject.is_ready() and subject.current_snapshot_binding() is None
        assert poll_entered.wait(2.0), "real final poll must read consumer metadata while ACK I/O is blocked"
        assert ack.exists() and not retirement_done.is_set()
        assert subject._queued_watch_retirement_epoch == subject._epoch
        unlink_release.set()
        assert retirement_done.wait(10.0)
        fixtures._assert_test_direct_lane_withdrawn(subject, ack)
        reply_release.set()
        for thread in threads:
            thread.join(10.0)
        assert results == [confirmed]
        (batch,) = calls
        assert batch["shutdown"] is True and 0 < batch["budget_ms"] < 1000
        if attempted:
            assert batch["consumer_candidates"] == {
                "attempted": candidate, "previous": accepted, "resident_generation": 17
            }
            assert "consumer" not in batch
        else:
            assert batch["consumer"] == {"resident_generation": 17, "publication": accepted}
            assert "consumer_candidates" not in batch
        assert (drain.pages, drain.records, drain.failures) == (2, 5, 0)
        assert drain._consumer_quiesced is confirmed
        assert subject._snapshot is snapshot and subject.current_snapshot_binding() is None
    finally:
        unlink_release.set()
        reply_release.set()
        for thread in threads:
            thread.join(10.0)
        subject.close()
    assert not errors and all(not thread.is_alive() for thread in threads)
