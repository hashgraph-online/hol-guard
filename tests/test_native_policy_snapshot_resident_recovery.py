"""A resident that stops answering is revived and waited for inside the hook budget."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard.hook_review.hook_worker_readiness import prepare_workspace_policy
from codex_plugin_scanner.guard.native_policy_snapshot import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.native_policy_snapshot_resident_recovery import (
    RESIDENT_NUDGE_MIN_INTERVAL_SECONDS,
    ResidentRecoveryPlan,
)
from codex_plugin_scanner.guard.store import GuardStore

from .native_policy_snapshot_test_fixtures import _ack, _DeterministicClock, _status

_TIMED_OUT = json.dumps({"error": "native_client_timed_out", "retryable": True}).encode()
RESIDENT_REVIVE_COOLDOWN_SECONDS = 30
RESIDENT_REVIVE_FAILURE_STREAK = 3
RESIDENT_REVIVE_MAX_ATTEMPTS = 3


def _idle_publisher(
    tmp_path: Path, clock: _DeterministicClock, *, poll_interval_seconds: float = 0.05
) -> NativePolicySnapshotPublisher:
    return NativePolicySnapshotPublisher(
        store=GuardStore(tmp_path / "guard-home"),
        client_request=lambda **_kwargs: b"unused",
        poll_interval_seconds=poll_interval_seconds,
        wall_clock=clock.wall_time,
        monotonic_clock=clock.monotonic_time,
    )


def _record_recovery(
    publisher: NativePolicySnapshotPublisher,
    next_streak: int,
    cooldown: int | None = None,
    *,
    code: str = "native_client_timed_out",
    previous_streak: int | None = None,
) -> None:
    publisher._record_error(
        code,
        retry_timing=(publisher._failure_count + 1, 0.05, 0.0),
        resident_recovery=ResidentRecoveryPlan(
            publisher.resident_failure_streak() if previous_streak is None else previous_streak,
            publisher._resident_revive_attempts,
            next_streak,
            cooldown,
        ),
    )


def test_repeated_resident_failures_revive_the_resident_once_per_cooldown(tmp_path: Path) -> None:
    clock = _DeterministicClock()
    publisher = _idle_publisher(tmp_path, clock)
    revived = threading.Event()
    calls: list[Path] = []

    def reviver(guard_home: Path) -> bool:
        calls.append(guard_home)
        revived.set()
        return True

    publisher._resident_reviver = reviver
    try:
        _record_recovery(publisher, 1)
        _record_recovery(publisher, 2)
        assert not revived.wait(0.2)
        _record_recovery(publisher, 3, RESIDENT_REVIVE_COOLDOWN_SECONDS)
        assert revived.wait(2.0)
        assert calls == [publisher.guard_home]

        # A revival that did not help is not repeated inside the cooldown.
        revived.clear()
        for next_streak in (4, 5, 6):
            _record_recovery(publisher, next_streak, RESIDENT_REVIVE_COOLDOWN_SECONDS)
        assert not revived.wait(0.2)

        clock.monotonic += RESIDENT_REVIVE_COOLDOWN_SECONDS + 1.0
        _record_recovery(publisher, 7, RESIDENT_REVIVE_COOLDOWN_SECONDS)
        assert revived.wait(2.0)
        assert len(calls) == 2
    finally:
        publisher.close()


def test_failures_that_are_not_the_resident_never_revive_it(tmp_path: Path) -> None:
    clock = _DeterministicClock()
    publisher = _idle_publisher(tmp_path, clock)
    revived = threading.Event()
    publisher._resident_reviver = lambda _home: revived.set() or True
    try:
        for _ in range(RESIDENT_REVIVE_FAILURE_STREAK + 2):
            _record_recovery(publisher, 0, code="native_policy_snapshot_ack_mismatch")
        assert not revived.wait(0.2)
        assert publisher.resident_failure_streak() == 0
    finally:
        publisher.close()


def test_native_recovery_receipt_uses_current_state_and_preserves_cooldown(tmp_path: Path, monkeypatch) -> None:
    clock = _DeterministicClock()
    clock.monotonic = 100.0
    publisher = _idle_publisher(tmp_path, clock)
    revive = Mock()
    monkeypatch.setattr(publisher, "_start_resident_revival", revive)
    # A late receipt for an already completed attempt cannot advance the
    # streak past the current consecutive failures.
    monkeypatch.setattr(publisher, "_plan_worker_retry", lambda _code: None)
    _record_recovery(publisher, 3, 30, previous_streak=2)
    assert publisher.resident_failure_streak() == 0
    revive.assert_not_called()

    _record_recovery(publisher, 1)
    _record_recovery(publisher, 2)
    _record_recovery(publisher, 3, 30)
    assert publisher.resident_failure_streak() == 3
    revive.assert_called_once_with()
    _record_recovery(publisher, 4, 30)
    revive.assert_called_once_with()

    clock.monotonic += RESIDENT_REVIVE_COOLDOWN_SECONDS
    _record_recovery(publisher, 5, 30)
    assert publisher.resident_failure_streak() == 5
    assert revive.call_count == 2
    publisher.close()


def test_a_resident_that_never_comes_back_stops_being_revived(tmp_path: Path) -> None:
    """Revival resets the crash-loop budget, so it cannot run forever without an acknowledgement."""
    clock = _DeterministicClock()
    publisher = _idle_publisher(tmp_path, clock)
    calls: list[Path] = []
    publisher._resident_reviver = lambda home: calls.append(home) is None
    try:
        _record_recovery(publisher, 1)
        _record_recovery(publisher, 2)
        _record_recovery(publisher, 3, RESIDENT_REVIVE_COOLDOWN_SECONDS)
        for next_streak in (4, 5):
            clock.monotonic += RESIDENT_REVIVE_COOLDOWN_SECONDS + 1.0
            _record_recovery(publisher, next_streak, RESIDENT_REVIVE_COOLDOWN_SECONDS)
        clock.monotonic += RESIDENT_REVIVE_COOLDOWN_SECONDS + 1.0
        _record_recovery(publisher, 6)
        deadline = time.monotonic() + 2.0
        while len(calls) < RESIDENT_REVIVE_MAX_ATTEMPTS and time.monotonic() < deadline:
            time.sleep(max(0, deadline - time.monotonic()))
        time.sleep(0.2)
        assert len(calls) == RESIDENT_REVIVE_MAX_ATTEMPTS

        # An acknowledgement refills the budget.
        with publisher._condition:
            publisher._note_resident_acknowledged_locked()
        _record_recovery(publisher, 1)
        _record_recovery(publisher, 2)
        _record_recovery(publisher, 3, RESIDENT_REVIVE_COOLDOWN_SECONDS)
        deadline = time.monotonic() + 2.0
        while len(calls) == RESIDENT_REVIVE_MAX_ATTEMPTS and time.monotonic() < deadline:
            time.sleep(max(0, deadline - time.monotonic()))
        assert len(calls) == RESIDENT_REVIVE_MAX_ATTEMPTS + 1
    finally:
        publisher.close()


def test_a_failure_the_resident_answered_ends_the_run_of_resident_failures(tmp_path: Path) -> None:
    clock = _DeterministicClock()
    publisher = _idle_publisher(tmp_path, clock)
    revived = threading.Event()
    publisher._resident_reviver = lambda _home: revived.set() or True
    try:
        _record_recovery(publisher, 1)
        _record_recovery(publisher, 2)
        _record_recovery(publisher, 0, code="native_policy_snapshot_ack_mismatch")
        assert publisher.resident_failure_streak() == 0
        _record_recovery(publisher, 1)
        assert publisher.resident_failure_streak() == 1
        assert not revived.wait(0.2)
    finally:
        publisher.close()


def test_a_revival_that_fails_or_does_not_help_is_logged(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    clock = _DeterministicClock()
    publisher = _idle_publisher(tmp_path, clock)
    outcomes = iter([False, OSError("runtime missing")])

    def reviver(_home: Path) -> bool:
        outcome = next(outcomes)
        if isinstance(outcome, OSError):
            raise outcome
        return outcome

    publisher._resident_reviver = reviver
    try:
        with caplog.at_level("INFO", logger="codex_plugin_scanner.guard.native_policy_snapshot_resident_recovery"):
            _record_recovery(publisher, 1)
            _record_recovery(publisher, 2)
            _record_recovery(publisher, 3, RESIDENT_REVIVE_COOLDOWN_SECONDS)
            thread = publisher._start_resident_revival()
            assert thread is not None
            thread.join(2.0)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and not (
                "did not bring the resident back" in caplog.text and "revival failed: OSError" in caplog.text
            ):
                time.sleep(max(0, deadline - time.monotonic()))
        assert "did not bring the resident back" in caplog.text
        assert "revival failed: OSError" in caplog.text
    finally:
        publisher.close()


def test_a_failing_reviver_cannot_break_the_publisher(tmp_path: Path) -> None:
    clock = _DeterministicClock()
    publisher = _idle_publisher(tmp_path, clock)
    attempted = threading.Event()

    def reviver(_home: Path) -> bool:
        attempted.set()
        raise OSError("runtime missing")

    publisher._resident_reviver = reviver
    try:
        _record_recovery(publisher, 1)
        _record_recovery(publisher, 2)
        _record_recovery(publisher, 3, RESIDENT_REVIVE_COOLDOWN_SECONDS)
        assert attempted.wait(2.0)
        assert publisher.last_error == "native_client_timed_out"
    finally:
        publisher.close()


def test_nudge_pulls_the_retry_forward_and_is_rate_limited(tmp_path: Path) -> None:
    clock = _DeterministicClock()
    publisher = _idle_publisher(tmp_path, clock, poll_interval_seconds=2.0)
    try:
        # The first attempt is still in flight, so there is nothing to retry.
        assert not publisher.nudge_retry()

        publisher._record_error("native_client_timed_out")
        retry_at = publisher._retry_not_before_monotonic
        assert retry_at is not None and retry_at > clock.monotonic
        publisher._note_publish_attempt()
        assert not publisher.nudge_retry()
        assert publisher._retry_not_before_monotonic == retry_at

        clock.monotonic += RESIDENT_NUDGE_MIN_INTERVAL_SECONDS + 0.01
        assert publisher.nudge_retry()
        assert publisher._retry_not_before_monotonic == clock.monotonic
        assert publisher._publish_event.is_set()
    finally:
        publisher.close()


def test_nudge_does_nothing_for_failures_a_retry_cannot_clear(tmp_path: Path) -> None:
    clock = _DeterministicClock()
    publisher = _idle_publisher(tmp_path, clock)
    try:
        publisher._record_error("native_command_program_binding_mismatch")
        clock.monotonic += 10.0
        publisher._publish_event.clear()
        assert not publisher.nudge_retry()
        assert not publisher._publish_event.is_set()
    finally:
        publisher.close()


def _publisher_with_flaky_resident(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    failures: int,
    poll_interval_seconds: float,
) -> tuple[NativePolicySnapshotPublisher, list[int]]:
    guard_home = tmp_path / "guard-home"
    store = GuardStore(guard_home)
    master = b"k" * 32
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda *, create: (master, "master-id"))
    calls: list[int] = []

    def client_request(**kwargs: object) -> bytes:
        calls.append(len(calls))
        if len(calls) <= failures:
            return _TIMED_OUT
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        return _ack(payload, guard_home=kwargs.get("guard_home"))

    publisher = NativePolicySnapshotPublisher(
        store=store,
        status_provider=_status,
        client_request=client_request,
        poll_interval_seconds=poll_interval_seconds,
    )
    return publisher, calls


@pytest.mark.usefixtures("simulated_native_posture_transport")
def test_publisher_recovers_after_failures_and_clears_the_streak(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    publisher, calls = _publisher_with_flaky_resident(
        tmp_path, monkeypatch, failures=RESIDENT_REVIVE_FAILURE_STREAK, poll_interval_seconds=0.05
    )
    revived = threading.Event()
    publisher._resident_reviver = lambda _home: revived.set() or True
    publisher.start()
    try:
        assert publisher.wait_until_ready(time.monotonic() + 10.0)
        assert revived.wait(2.0)
        assert len(calls) == RESIDENT_REVIVE_FAILURE_STREAK + 1
        assert publisher.resident_failure_streak() == 0
        assert publisher.last_error is None
    finally:
        publisher.close()


@pytest.mark.usefixtures("simulated_native_posture_transport")
def test_waiting_hook_does_not_sit_out_the_publisher_backoff(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Without a nudge the publisher backs off for five seconds after the first
    # failure, longer than the hook is willing to wait.
    publisher, calls = _publisher_with_flaky_resident(tmp_path, monkeypatch, failures=2, poll_interval_seconds=5.0)
    # The injected resident supplies the ACK. Keep its fixture independent of
    # verifier provisioning and resident startup when measuring retry backoff.
    monkeypatch.setattr(publisher, "_provision_verifier_key", lambda: None)
    worker = Mock(_publish_native_policy=True, policy_snapshot_publisher=publisher, store=publisher.store)
    started = time.monotonic()
    try:
        binding = prepare_workspace_policy(worker, None, deadline=started + 4.0, now=started)
        assert binding is not None
        assert time.monotonic() - started < 4.0
        assert len(calls) == 3
    finally:
        publisher.close()


class _StuckPublisher:
    """A publisher whose resident is down; records how the barrier treats it."""

    def __init__(self, *, streak: int, last_error: str = "native_client_timed_out") -> None:
        self.streak = streak
        self.last_error = last_error
        self.waits: list[float] = []
        self.nudges = 0

    def start(self) -> None:
        return None

    def register_workspace(self, _workspace: object, *, deadline: float | None = None) -> None:
        return None

    def workspace_policy_pending(self, _workspace: object) -> bool:
        return False

    def workspace_admissible_without_overlay(self, _workspace: object, *, deadline: float | None = None) -> bool:
        return False

    def resident_failure_streak(self) -> int:
        return self.streak

    def nudge_retry(self) -> bool:
        self.nudges += 1
        return True

    def wait_until_ready(self, deadline: float, **_kwargs: object) -> bool:
        self.waits.append(deadline)
        time.sleep(max(0, deadline - time.monotonic()))
        return False

    def current_snapshot_binding(self) -> None:
        return None

    def current_snapshot(self) -> None:
        return None


def test_closed_publisher_does_not_spin_during_hook_readiness() -> None:
    class Retired:
        closed = True
        last_error = None
        nudges = 0
        waits = 0

        def nudge_retry(self) -> bool:
            self.nudges += 1
            return False

        def wait_until_ready(self, _deadline: float) -> bool:
            self.waits += 1
            return False

    retired = Retired()
    started = time.monotonic()
    worker = Mock(_publish_native_policy=True, policy_snapshot_publisher=retired, store=None)
    assert prepare_workspace_policy(worker, None, deadline=started + 2.0, now=started) is None
    assert retired.nudges == retired.waits == 0
    assert time.monotonic() - started < 1.0


def test_publisher_retired_while_waiting_stops_without_busy_spin() -> None:
    class Retiring:
        closed = False
        last_error = None
        nudges = 0
        waits = 0

        def start(self) -> None:
            return None

        def nudge_retry(self) -> bool:
            self.nudges += 1
            return False

        def wait_until_ready(self, _deadline: float) -> bool:
            self.waits += 1
            self.closed = True
            return False

    retiring = Retiring()
    started = time.monotonic()
    worker = Mock(_publish_native_policy=True, policy_snapshot_publisher=retiring, store=None)
    assert prepare_workspace_policy(worker, None, deadline=started + 2.0, now=started) is None
    assert retiring.nudges == retiring.waits == 1
    assert time.monotonic() - started < 1.0


def test_repeated_resident_failures_fail_the_hook_fast(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    publisher = _StuckPublisher(streak=4)
    worker = Mock(_publish_native_policy=True, policy_snapshot_publisher=publisher, store=None)
    started = time.monotonic()

    assert prepare_workspace_policy(worker, None, deadline=started + 30.0, now=started) is None

    assert publisher.waits == []
    assert publisher.nudges == 1  # one more attempt, so the next hook may find the resident back
    assert time.monotonic() - started < 1.0


def test_first_resident_failures_are_waited_for_within_the_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    publisher = _StuckPublisher(streak=1)
    worker = Mock(_publish_native_policy=True, policy_snapshot_publisher=publisher, store=None)
    started = time.monotonic()
    deadline = started + 0.6

    assert prepare_workspace_policy(worker, None, deadline=deadline, now=started) is None

    assert len(publisher.waits) >= 1
    assert max(publisher.waits) <= deadline


def test_wait_gives_up_when_the_failures_repeat_midway(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    publisher = _StuckPublisher(streak=1)
    original_wait = publisher.wait_until_ready

    def escalating_wait(deadline: float, **kwargs: object) -> bool:
        publisher.streak = 4
        return original_wait(deadline, **kwargs)

    publisher.wait_until_ready = escalating_wait  # type: ignore[method-assign]
    worker = Mock(_publish_native_policy=True, policy_snapshot_publisher=publisher, store=None)
    started = time.monotonic()

    assert prepare_workspace_policy(worker, None, deadline=started + 30.0, now=started) is None

    assert len(publisher.waits) == 1
    assert time.monotonic() - started < 2.0


def test_only_a_published_policy_ends_a_publishers_fault(tmp_path: Path) -> None:
    clock = _DeterministicClock()
    publisher = _idle_publisher(tmp_path, clock)

    def published() -> None:
        with publisher._condition:
            publisher._note_resident_acknowledged_locked()

    try:
        # A replacement that never published must not look like a recovery.
        _record_recovery(publisher, 1)
        assert publisher.failing_ms() is None

        published()
        _record_recovery(publisher, 1)
        clock.monotonic += 30
        # A queued republish clears the error, not the fault.
        publisher.request_publish()
        assert publisher.last_error is None
        assert publisher.failing_ms() == 30_000
        _record_recovery(publisher, 2)
        clock.monotonic += 30
        assert publisher.failing_ms() == 60_000

        # A hook refused just before the recovery still learns when it began.
        published()
        assert publisher.failing_ms() == 60_000
        _record_recovery(publisher, 1)
        assert publisher.failing_ms() == 0
    finally:
        publisher.close()
