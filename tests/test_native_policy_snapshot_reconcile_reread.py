"""One missed store reply does not withdraw a policy that nothing changed."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_policy_snapshot_reconcile as reconcile
from codex_plugin_scanner.guard.native_guard_store import NativeGuardStoreUnavailable
from codex_plugin_scanner.guard.native_policy_snapshot import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.sqlite_tuning import sqlite_operation_deadline_monotonic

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
    replaced = (inputs, (("runtime", (1, 2, 3)),))
    monkeypatch.setattr(publisher, "_current_input_fingerprint", lambda: replaced)

    def accept_then_fail(fingerprint: object) -> None:
        publisher._input_fingerprint = fingerprint
        raise _unanswered()

    monkeypatch.setattr(publisher, "_accept_resident_fingerprint", accept_then_fail)
    deadlines = _answers(publisher, monkeypatch, lambda: False)

    reconcile.reconcile_policy_inputs(publisher)

    assert not publisher.is_ready()
    assert deadlines == []
