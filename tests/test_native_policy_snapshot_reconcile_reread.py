"""Ancillary retries retain readiness; unread policy does not."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_policy_snapshot_reconcile as reconcile
from codex_plugin_scanner.guard.native_guard_store import NativeGuardStoreUnavailable
from codex_plugin_scanner.guard.native_policy_snapshot import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.native_policy_snapshot_constants import NativePolicySnapshotError
from codex_plugin_scanner.guard.sqlite_tuning import sqlite_operation_deadline_monotonic

from . import test_native_policy_snapshot_reconcile_contention as reconcile_fixtures
from .native_policy_snapshot_test_fixtures import _DeterministicClock
from .test_native_policy_snapshot_reconcile_contention import _acked_publisher

_RECHECKS = (
    "_recheck_direct_lane_local_cli",
    "_recheck_direct_lane_review_facts",
    "_recheck_direct_lane_structured_output",
    "_recheck_direct_lane_mcp_relay",
    "_recheck_direct_lane_saved_state",
)


def _unanswered(reason: str = "native_guard_store_unavailable") -> NativeGuardStoreUnavailable:
    error = NativeGuardStoreUnavailable("Guard store native runtime unavailable.")
    error.reason = reason
    return error


def _busy() -> sqlite3.OperationalError:
    return sqlite3.OperationalError("database is locked")


@pytest.fixture
def publisher(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    clock = _DeterministicClock()
    subject = _acked_publisher(tmp_path, clock, "enforce")
    fingerprint = subject._current_input_fingerprint()
    subject._input_fingerprint = fingerprint
    monkeypatch.setattr(subject, "_current_input_fingerprint", lambda: fingerprint)
    monkeypatch.setattr(reconcile, "_REREAD_PAUSES_SECONDS", (0.0, 0.0))
    for name in _RECHECKS:
        monkeypatch.setattr(subject, name, lambda *_args, **_kwargs: None)
    subject._reconcile_due_monotonic = clock.monotonic
    yield subject
    subject.close()


def _answers(publisher: NativePolicySnapshotPublisher, monkeypatch, *answers: Callable[[], bool]) -> list[float | None]:
    deadlines: list[float | None] = []

    def read(_changed_paths: object = None) -> bool:
        answer = answers[min(len(deadlines), len(answers) - 1)]
        deadlines.append(sqlite_operation_deadline_monotonic())
        return answer()

    monkeypatch.setattr(publisher, "_policy_input_changed", read)
    return deadlines


def _raises(error: BaseException) -> Callable[[], bool]:
    def fail() -> bool:
        raise error

    return fail


@pytest.mark.parametrize("error", [_unanswered(), _busy()])
def test_one_unanswered_read_keeps_the_acknowledged_policy(publisher, monkeypatch, error) -> None:
    deadlines = _answers(publisher, monkeypatch, _raises(error), lambda: False)

    reconcile.reconcile_policy_inputs(publisher)

    assert publisher.is_ready()
    assert not publisher._publish_event.is_set()
    assert deadlines[0] is None
    assert len(deadlines) == 2
    assert deadlines[1] is not None, "the repeated read is bounded"


def test_a_change_found_by_the_repeated_read_withdraws_the_policy(publisher, monkeypatch) -> None:
    _answers(publisher, monkeypatch, _raises(_unanswered()), lambda: True)

    reconcile.reconcile_policy_inputs(publisher)

    assert not publisher.is_ready()
    assert publisher._publish_event.is_set()


def test_a_store_that_stays_silent_withdraws_the_policy(publisher, monkeypatch) -> None:
    deadlines = _answers(publisher, monkeypatch, _raises(_unanswered()))

    reconcile.reconcile_policy_inputs(publisher)

    assert not publisher.is_ready()
    assert publisher._publish_event.is_set()
    assert len(deadlines) == 3


@pytest.mark.parametrize(
    "error",
    [
        _unanswered("native_guard_store_request_invalid"),
        sqlite3.DatabaseError("database disk image is malformed"),
        ValueError("invalid policy row"),
    ],
)
def test_an_answer_that_is_an_error_withdraws_without_a_second_read(publisher, monkeypatch, error) -> None:
    deadlines = _answers(publisher, monkeypatch, _raises(error))

    reconcile.reconcile_policy_inputs(publisher)

    assert not publisher.is_ready()
    assert len(deadlines) == 1


def test_a_detected_change_is_not_kept_while_the_store_is_silent(publisher, monkeypatch) -> None:
    def withdraw_then_fail() -> bool:
        with publisher._condition:
            publisher._acked = False
        raise _unanswered()

    deadlines = _answers(publisher, monkeypatch, withdraw_then_fail, lambda: False)

    reconcile.reconcile_policy_inputs(publisher)

    assert not publisher.is_ready()
    assert len(deadlines) == 1


def test_a_replaced_resident_is_not_kept_while_the_store_is_silent(publisher, monkeypatch) -> None:
    inputs, _resident = publisher._input_fingerprint
    replaced = (inputs, (("another-runtime", 1, 10),))
    monkeypatch.setattr(publisher, "_current_input_fingerprint", lambda: replaced)

    def accept_then_fail(fingerprint: object) -> None:
        publisher._input_fingerprint = fingerprint
        raise _unanswered()

    monkeypatch.setattr(publisher, "_accept_resident_fingerprint", accept_then_fail)
    deadlines = _answers(publisher, monkeypatch, lambda: False)

    reconcile.reconcile_policy_inputs(publisher)

    assert not publisher.is_ready()
    assert deadlines == []


@pytest.mark.parametrize(
    "cause",
    [_unanswered(), _busy(), sqlite3.DatabaseError("database disk image is malformed")],
)
def test_an_unanswered_policy_comparison_withdraws_before_retry(publisher, monkeypatch, cause) -> None:
    compiles: list[None] = []

    def compile_policy(**_kwargs: object) -> object:
        compiles.append(None)
        raise NativePolicySnapshotError("native_policy_snapshot_policy_unavailable") from cause

    monkeypatch.setattr(publisher, "_compiled_effective_policy", compile_policy)

    reconcile.reconcile_policy_inputs(publisher)

    assert len(compiles) == 1
    assert publisher.current_snapshot_binding() is None
    assert publisher._publish_event.is_set()


@pytest.mark.parametrize("wrapped", [False, True])
@pytest.mark.parametrize("renewal_queued", [False, True])
@pytest.mark.parametrize("mode", ["enforce", "observe"])
def test_a_policy_that_cannot_be_compiled_is_withdrawn_in_every_mode(
    tmp_path, monkeypatch, mode, renewal_queued, wrapped
) -> None:
    subject = _acked_publisher(tmp_path, _DeterministicClock(), mode)
    monkeypatch.setattr(reconcile, "_REREAD_PAUSES_SECONDS", (0.0, 0.0))

    def compile_policy(**_kwargs: object) -> object:
        if not wrapped:
            raise _busy()
        raise NativePolicySnapshotError("native_policy_snapshot_policy_unavailable") from _unanswered()

    monkeypatch.setattr(subject, "_compiled_effective_policy", compile_policy)
    subject._input_fingerprint = subject._current_input_fingerprint()
    subject._reconcile_due_monotonic = 0.0
    if renewal_queued:
        subject._renewal_after_generation = 1
    try:
        reconcile.reconcile_policy_inputs(subject)

        assert subject.current_snapshot_binding() is None
        assert subject._publish_event.is_set()

        epoch = subject._epoch
        subject._reconcile_due_monotonic = 0.0
        reconcile.reconcile_policy_inputs(subject)
        assert subject._epoch == epoch, "a later failed poll keeps the retry backoff"
    finally:
        subject.close()


@pytest.mark.parametrize("name", ["guard.db", "guard.db-wal", "config.toml"])
def test_a_moved_input_is_not_kept_while_the_store_is_silent(publisher, monkeypatch, name) -> None:
    inputs, resident = publisher._input_fingerprint
    path = str(publisher.guard_home / name)
    others = (item for item in inputs if item[0] != path)
    moved = ((*others, (path, (9, 9, 9, 9))), resident)
    monkeypatch.setattr(publisher, "_current_input_fingerprint", lambda: moved)
    deadlines = _answers(publisher, monkeypatch, _raises(_unanswered()), lambda: False)

    reconcile.reconcile_policy_inputs(publisher)

    assert not publisher.is_ready()
    assert len(deadlines) == 1


def test_a_database_change_after_the_files_were_sampled_is_not_kept(publisher, monkeypatch) -> None:
    before = publisher._input_fingerprint
    inputs, resident = before
    path = str(publisher.guard_home / "guard.db")
    moved = ((*(item for item in inputs if item[0] != path), (path, (9, 9, 9, 9))), resident)
    current = [before]
    monkeypatch.setattr(publisher, "_current_input_fingerprint", lambda: current[0])

    def change_policy_then_fail() -> bool:
        current[0] = moved
        raise _unanswered()

    deadlines = _answers(publisher, monkeypatch, change_policy_then_fail, lambda: False)

    reconcile.reconcile_policy_inputs(publisher)

    assert publisher.current_snapshot_binding() is None
    assert len(deadlines) == 1


def test_a_queued_renewal_is_not_delayed_by_a_repeated_read(publisher, monkeypatch) -> None:
    publisher._renewal_after_generation = 7
    deadlines = _answers(publisher, monkeypatch, _raises(_unanswered()), lambda: False)

    reconcile.reconcile_policy_inputs(publisher)

    assert len(deadlines) == 1
    assert publisher._renewal_after_generation == 7


def test_hook_traffic_on_the_same_resident_does_not_prevent_the_repeated_read(publisher, monkeypatch) -> None:
    before = (publisher._input_fingerprint[0], (("runtime", 1, 10),))
    touched = (before[0], (("runtime", 2, 10),))
    publisher._input_fingerprint = before
    monkeypatch.setattr(publisher, "_current_input_fingerprint", lambda: touched)
    deadlines = _answers(publisher, monkeypatch, _raises(_unanswered()), lambda: False)

    reconcile.reconcile_policy_inputs(publisher)

    assert publisher.is_ready()
    assert len(deadlines) == 2


def test_a_publish_requested_during_the_pause_skips_the_repeated_read(publisher, monkeypatch) -> None:
    deadlines = _answers(publisher, monkeypatch, _raises(_unanswered()), lambda: False)

    def change_policy(_pause: float) -> bool:
        publisher.request_publish()
        return False

    monkeypatch.setattr(publisher._close_event, "wait", change_policy)

    reconcile.reconcile_policy_inputs(publisher)

    assert not publisher.is_ready()
    assert len(deadlines) == 1


def test_a_repeated_read_that_overruns_withdraws_the_policy_while_it_runs(publisher, monkeypatch) -> None:
    monkeypatch.setattr(reconcile, "_REREAD_BUDGET_SECONDS", 0.2)
    withdrawn_during_read: list[bool] = []

    def slow_compile() -> bool:
        with publisher._condition:
            withdrawn_during_read.append(publisher._condition.wait_for(lambda: not publisher._acked, timeout=3.0))
        return False

    _answers(publisher, monkeypatch, _raises(_unanswered()), slow_compile)

    reconcile.reconcile_policy_inputs(publisher)

    assert withdrawn_during_read == [True]
    assert not publisher.is_ready()


def _captured_timers(monkeypatch) -> list[Callable[[], None]]:
    callbacks: list[Callable[[], None]] = []

    class _Timer:
        daemon = False

        def __init__(self, _seconds: float, callback: Callable[[], None]) -> None:
            callbacks.append(callback)

        def start(self) -> None:
            pass

        def cancel(self) -> None:
            pass

    monkeypatch.setattr(reconcile.threading, "Timer", _Timer)
    return callbacks


def test_a_timer_that_fires_after_a_finished_repeat_keeps_the_policy(publisher, monkeypatch) -> None:
    callbacks = _captured_timers(monkeypatch)
    _answers(publisher, monkeypatch, _raises(_unanswered()), lambda: False)
    reconcile.reconcile_policy_inputs(publisher)

    callbacks[0]()

    assert publisher.is_ready()
    assert not publisher._publish_event.is_set()


def test_a_timer_that_fires_after_a_newer_publish_does_not_withdraw_it(publisher, monkeypatch) -> None:
    callbacks = _captured_timers(monkeypatch)

    def publish_during_the_read() -> bool:
        publisher.request_publish()
        with publisher._condition:
            publisher._acked = True
        callbacks[0]()
        return False

    _answers(publisher, monkeypatch, _raises(_unanswered()), publish_during_the_read)
    reconcile.reconcile_policy_inputs(publisher)

    assert publisher.is_ready()


class _ClearedByAnotherThread:
    """The fingerprint field, cleared by a workspace registration after one read."""

    def __init__(self, value: object) -> None:
        self.value = value

    def __get__(self, _instance: object, _owner: object = None) -> object:
        value, self.value = self.value, None
        return value

    def __set__(self, _instance: object, value: object) -> None:
        self.value = value


@pytest.mark.parametrize("moved", ["inputs", "resident"])
def test_a_fingerprint_cleared_mid_pass_does_not_end_the_publisher(publisher, monkeypatch, moved) -> None:
    inputs = (("config", (1, 1, 1, 1)),)
    resident = (("runtime", 1, 10),)
    current = ((("config", (2, 1, 1, 1)),), resident) if moved == "inputs" else (inputs, (("runtime", 2, 10),))
    accept = publisher._accept_resident_fingerprint
    # A subclass keeps the property away from every other publisher.
    field = _ClearedByAnotherThread((inputs, resident))
    publisher.__dict__.pop("_input_fingerprint")
    publisher.__class__ = type("_Raced", (type(publisher),), {"_input_fingerprint": field})
    monkeypatch.setattr(publisher, "_current_input_fingerprint", lambda: current)
    _answers(publisher, monkeypatch, lambda: False)

    if moved == "resident":
        accept(current)
    else:
        reconcile._reconcile(publisher)

    assert field.value == current


def test_a_missed_ancillary_read_after_comparison_can_retry(publisher, monkeypatch) -> None:
    reads: list[float | None] = []
    monkeypatch.setattr(publisher, "_policy_input_changed", lambda: False)

    def read_ancillary() -> None:
        reads.append(sqlite_operation_deadline_monotonic())
        if len(reads) == 1:
            raise _busy()

    monkeypatch.setattr(publisher, "_recheck_direct_lane_review_facts", read_ancillary)
    reconcile.reconcile_policy_inputs(publisher)

    assert publisher.current_snapshot_binding() is not None
    assert reads[0] is None and reads[1] is not None and len(reads) == 2
    assert not publisher._publish_event.is_set()


def test_cross_process_posture_change_after_retry_admission_has_no_old_binding(
    tmp_path, monkeypatch, native_hook_force: Path
) -> None:
    from codex_plugin_scanner.guard import config

    subject = _acked_publisher(tmp_path, _DeterministicClock(), "observe")
    # This is a separate-process simulation: keep the real settings writer,
    # suppress only its process-local notification. No native mutation fence
    # is mocked, and no real account or user policy is involved.
    monkeypatch.setattr(config, "notify_native_policy_mutation", lambda _home: None)
    assert config.update_guard_settings(
        subject.guard_home, {"protection_posture": "watch"}, skip_approval_gate=True
    ).protection_posture == "watch"
    ack = reconcile_fixtures._publish_test_direct_lane_ack(subject)
    sample = subject._current_input_fingerprint
    before = sample()
    subject._input_fingerprint = before
    subject._reconcile_due_monotonic = 0.0
    # Pin both pre-failure samples to a real pre-write observation so the
    # test deterministically orders the mutation after the retry admission.
    monkeypatch.setattr(subject, "_current_input_fingerprint", lambda: before)

    def unread(**_kwargs: object) -> object:
        raise NativePolicySnapshotError("native_policy_snapshot_policy_unavailable") from _unanswered()

    monkeypatch.setattr(subject, "_compiled_effective_policy", unread)
    # Freeze only reconciliation's timer to order the mutation before expiry;
    # the actual timer behavior has separate existing tests.
    monkeypatch.setattr(reconcile, "threading", SimpleNamespace(Timer=threading.Timer))
    callbacks = _captured_timers(monkeypatch)
    reached, release = threading.Event(), threading.Event()
    retry_pauses: list[None] = []
    errors: list[BaseException] = []
    lane_closed: list[None] = []
    close_lane = subject._close_direct_lane_ack

    def close_and_record() -> None:
        close_lane()
        lane_closed.append(None)

    monkeypatch.setattr(subject, "_close_direct_lane_ack", close_and_record)

    def pause(_seconds: float) -> bool:
        retry_pauses.append(None)
        reached.set()
        assert release.wait(10.0)
        return False

    monkeypatch.setattr(subject._close_event, "wait", pause)

    def reconcile_once() -> None:
        try:
            reconcile.reconcile_policy_inputs(subject)
        except BaseException as error:
            errors.append(error)
        finally:
            reached.set()

    worker = threading.Thread(target=reconcile_once)
    try:
        assert subject.current_snapshot_binding() is not None
        reconcile_fixtures._assert_test_direct_lane_live(subject, ack)
        worker.start()
        assert reached.wait(10.0), "the pass must either withdraw or enter its retry pause"
        direct_before_write = (subject._direct_lane_ack_target, subject._direct_lane_lease_expires_at_ms, ack.exists())
        assert config.update_guard_settings(
            subject.guard_home, {"protection_posture": "protected"}, skip_approval_gate=True
        ).protection_posture == "protected"
        assert sample()[0] != before[0], "the real separate-process-style write changes a policy input"
        # Previously the failed comparison entered the pause with the old
        # Watch binding still live. The new path withdraws before that pause.
        assert subject.current_snapshot_binding() is None
        assert direct_before_write == (None, 0, False)
        reconcile_fixtures._assert_test_direct_lane_withdrawn(subject, ack)
        assert lane_closed and retry_pauses == [] and callbacks == []
        assert subject._publish_event.is_set()
    finally:
        release.set()
        if worker.ident is not None:
            worker.join(10.0)
        subject.close()
    assert not worker.is_alive() and not errors


def test_a_scope_that_cannot_open_has_not_compared_the_policy(publisher, monkeypatch) -> None:
    @contextmanager
    def unread_scope() -> Iterator[None]:
        if publisher._acked:
            raise _busy()
        yield

    monkeypatch.setattr(publisher.store, "connection_scope", unread_scope)
    callbacks = _captured_timers(monkeypatch)
    reconcile.reconcile_policy_inputs(publisher)

    assert publisher.current_snapshot_binding() is None
    assert publisher._publish_event.is_set()
    assert callbacks == [], "a scope that did not read policy cannot enter the ancillary retry"
