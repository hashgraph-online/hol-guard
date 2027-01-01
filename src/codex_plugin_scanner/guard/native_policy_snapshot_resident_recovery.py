"""Bring a native resident that stopped answering back inside the hook budget.

A hook waits a few seconds for the publisher's acknowledgement. When the
resident hangs or refuses connections, the publisher used to retry on its own
exponential schedule and nothing ever asked the resident to come back, so every
hook in the meantime spent its whole budget and then told the agent the policy
was not ready. Three things close that gap:

* a waiting hook pulls the next publish attempt forward (``nudge_retry``);
* a run of consecutive resident failures lifts the respawn pacing in the
  background (``revive_native_resident``), at most once per cooldown;
* the hook barrier stops waiting once the failures have repeated, so a dead
  resident answers fast with advice instead of burning each hook's budget.

Nothing here can approve anything. An unavailable resident still means the hook
fails closed; this only shortens how long that takes to end.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple, cast

from .native_policy_snapshot_codec import _canonical_json_bytes_v3, _strict_json_loads_v3
from .native_policy_snapshot_constants import NativePolicySnapshotError
from .runtime_health.reason_codes import record_reason

if TYPE_CHECKING:
    from .native_policy_snapshot_publisher import NativePolicySnapshotPublisher
    from .native_runtime import NativeRuntimeStatus

# Waiting hooks cannot start publish attempts faster than this.
RESIDENT_NUDGE_MIN_INTERVAL_SECONDS = 0.5

logger = logging.getLogger(__name__)

_RETRY_COMMAND_FEATURE = "native-policy-snapshot-publication-retry-v1"
_RETRY_PLAN_TIMEOUT_SECONDS = 0.15


class ResidentRecoveryPlan(NamedTuple):
    previous_streak: int
    previous_attempts: int
    next_streak: int
    cooldown_seconds: int | None


def _retry_runtime_path(status: NativeRuntimeStatus) -> Path | None:
    if (
        status.available
        and status.compatible
        and status.identity is not None
        and status.capabilities is not None
        and _RETRY_COMMAND_FEATURE in status.capabilities.features
    ):
        return status.identity.path
    return None


def _publication_retry_receipt(
    code: str,
    failure_count: int,
    poll_seconds: float,
    resident_recovery: tuple[int, int],
    stop_event: threading.Event,
    *,
    deadline: float,
) -> NativePolicySnapshotRetryError | None:
    """Plan retry timing without starting a resident or changing its selection."""
    from .native_runtime import _run_native_process, native_bundled_helper_status, native_runtime_status

    if stop_event.is_set():
        return None
    try:
        path = _retry_runtime_path(native_runtime_status(cached_only=True, deadline_monotonic=deadline))
        if path is None and not stop_event.is_set():
            path = _retry_runtime_path(native_bundled_helper_status(deadline_monotonic=deadline))
        if path is None or stop_event.is_set():
            return None
        request = _canonical_json_bytes_v3(
            {
                "error": code,
                "retry": {
                    "failure_count": failure_count,
                    "poll_seconds": poll_seconds,
                    "resident_recovery": resident_recovery,
                },
            },
        ).decode("utf-8")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        output = _run_native_process(
            path,
            ("policy-snapshot-publication-retry", "--stdin"),
            input_text=request,
            timeout_seconds=remaining,
            output_limit=1024,
            stop_event=stop_event,
            bounded_input_deadline=deadline,
        )
        if output is None:
            return None
        answer = _strict_json_loads_v3(output.encode("utf-8"))
    except (OSError, RuntimeError, ValueError):
        return None
    if not isinstance(answer, dict) or answer.get("error") != code:
        return None
    receipt = NativePolicySnapshotRetryError.from_receipt(
        code,
        answer.get("retry_timing"),
        answer.get("resident_recovery"),
    )
    if receipt is None or receipt.timing[0] != failure_count or receipt.recovery is None:
        return None
    if (receipt.recovery.previous_streak, receipt.recovery.previous_attempts) != resident_recovery:
        return None
    return receipt


class NativePolicySnapshotResidentRecoveryMixin:
    """Publisher state and actions for resident recovery."""

    _resident_failure_streak: int = 0
    _fault_began_monotonic: float | None = None
    _published_since_fault: bool = False
    _last_attempt_monotonic: float | None = None
    _last_revive_monotonic: float | None = None
    _resident_revive_attempts: int = 0
    _resident_reviver: Callable[[Path], bool] | None = None
    _retry_probe: threading.Thread | None = None
    # The queued Watch withdrawal has dropped daemon readiness, but its
    # owned direct-lane file is still being retired.
    _queued_watch_retirement_epoch: int | None = None
    # Exact epoch, generation, failure count and retry time whose stale
    # runtime-unavailable error was cleared for that queued recovery.
    _queued_unread_retry: tuple[int, int, int, float] | None = None

    def _init_resident_recovery(self, reviver: Callable[[Path], bool] | None = None) -> None:
        self._resident_failure_streak = 0
        self._fault_began_monotonic = None
        self._published_since_fault = False
        self._last_attempt_monotonic = None
        self._last_revive_monotonic = None
        self._resident_revive_attempts = 0
        self._resident_reviver = reviver
        self._retry_probe = None
        self._queued_watch_retirement_epoch = None
        self._queued_unread_retry = None

    def resident_failure_streak(self) -> int:
        """Consecutive resident failures since the last acknowledgement."""

        publisher = cast("NativePolicySnapshotPublisher", self)
        with publisher._condition:
            return publisher._resident_failure_streak

    def failing_ms(self) -> int | None:
        """How long ago the latest fault began, or None without a published policy before it.

        A queued republish clears the last error but starts no new fault: only a
        published policy ends one. It is still reported after that, for a hook
        that was refused just before. A new publisher cannot say when it began.
        """

        publisher = cast("NativePolicySnapshotPublisher", self)
        with publisher._condition:
            began = publisher._fault_began_monotonic
            return None if began is None else max(0, int((publisher._monotonic_clock() - began) * 1_000))

    def nudge_retry(self, *, force: bool = False) -> bool:
        """Pull the next publish attempt forward for a caller that is waiting.

        Returns True when an attempt was queued. Attempts are rate limited so a
        burst of hooks cannot turn one hung resident into a connection storm,
        and nothing is queued for a failure a retry cannot clear.
        """

        from .native_policy_snapshot_constants import POLICY_SNAPSHOT_UNRECOVERABLE_ERRORS

        publisher = cast("NativePolicySnapshotPublisher", self)
        with publisher._condition:
            if publisher._closed or publisher._acked:
                return False
            if publisher._last_error in POLICY_SNAPSHOT_UNRECOVERABLE_ERRORS:
                return False
            now = publisher._monotonic_clock()
            retry_at = publisher._retry_not_before_monotonic
            queued_recovery = False
            if publisher._last_error is None:
                # Normally no error means an attempt is already in flight.
                # Only the exact still-queued unread Watch recovery is an
                # exception, and only while its old retry timer is pending.
                snapshot = publisher._snapshot
                generation = snapshot.get("generation") if snapshot is not None else None
                queued_recovery = (
                    snapshot is not None
                    and snapshot.get("mode") == "observe"
                    and type(generation) is int
                    and generation > 0
                    and publisher._renewal_after_generation == generation
                    and publisher._failure_count > 0
                    and retry_at is not None
                    and retry_at > now
                    and publisher._queued_unread_retry
                    == (publisher._epoch, generation, publisher._failure_count, retry_at)
                )
                if not queued_recovery:
                    return False
            last = publisher._last_attempt_monotonic
            if not force and last is not None and now - last < RESIDENT_NUDGE_MIN_INTERVAL_SECONDS:
                return False
            if retry_at is not None and retry_at > now:
                publisher._retry_not_before_monotonic = now
            if queued_recovery:
                publisher._queued_unread_retry = None
            if publisher._queued_watch_retirement_epoch is not None:
                # The retiring pass publishes the event after file
                # cleanup; it will already see the nudged timer.
                return True
        publisher._publish_event.set()
        return True

    def _note_publish_attempt(self) -> None:
        publisher = cast("NativePolicySnapshotPublisher", self)
        with publisher._condition:
            publisher._last_attempt_monotonic = publisher._monotonic_clock()

    def _plan_worker_retry(self, code: str) -> NativePolicySnapshotRetryError | None:
        publisher = cast("NativePolicySnapshotPublisher", self)
        deadline = time.monotonic() + _RETRY_PLAN_TIMEOUT_SECONDS
        answer: list[NativePolicySnapshotRetryError | None] = []
        stop_event = publisher._close_event
        with publisher._condition:
            if stop_event.is_set() or (self._retry_probe is not None and self._retry_probe.is_alive()):
                return None
            failure_count = publisher._failure_count + 1
            poll_seconds = publisher._poll_interval_seconds
            recovery_state = publisher._resident_failure_streak, publisher._resident_revive_attempts

            def plan() -> None:
                answer.append(
                    _publication_retry_receipt(
                        code, failure_count, poll_seconds, recovery_state, stop_event, deadline=deadline
                    )
                )

            # The launcher owns cleanup, which can outlast the publisher's wait.
            probe = threading.Thread(target=plan, name="hol-guard-publication-retry", daemon=True)
            try:
                probe.start()
            except RuntimeError:
                return None
            self._retry_probe = probe
        probe.join(max(0.0, deadline - time.monotonic()))
        if time.monotonic() < deadline and not probe.is_alive() and answer:
            return answer[0]
        return None

    def _record_error(
        self,
        error: str,
        *,
        retry_timing: tuple[int, float, float] | None = None,
        resident_recovery: ResidentRecoveryPlan | None = None,
        publish_epoch: int | None = None,
    ) -> None:
        publisher = cast("NativePolicySnapshotPublisher", self)
        safe = error.strip().lower()
        if (
            not safe
            or len(safe) > 128
            or not safe.isascii()
            or not all(character.isalnum() or character in "_-=,:?" for character in safe)
        ):
            safe = "native_policy_snapshot_publish_failed"
        with publisher._condition:
            if publisher._closed:
                return
            if publish_epoch is not None and publisher._epoch != publish_epoch:
                # An invalidation during publication resets the retry state.
                # Retain the observed refusal and get a plan for that new state.
                retry_timing = None
                resident_recovery = None
            publish_epoch = publisher._epoch
            current_state = publisher._resident_failure_streak, publisher._resident_revive_attempts
            expected_failure = publisher._failure_count + 1
        timing = retry_timing if safe == error and retry_timing and retry_timing[0] == expected_failure else None
        recovery = resident_recovery if safe == error else None
        if recovery is not None and (recovery.previous_streak, recovery.previous_attempts) != current_state:
            recovery = None
        if timing is None or recovery is None:
            receipt = self._plan_worker_retry(safe)
            if receipt is not None and receipt.timing[0] == expected_failure:
                timing = timing or receipt.timing
                recovery = recovery or receipt.recovery
        record_reason("native_policy_publication_failed", f"code={safe}")
        with publisher._condition:
            if publisher._closed:
                return
            # Before the epoch check: an attempt that newer policy replaced has
            # failed all the same, and nothing has been published since.
            if publisher._published_since_fault:
                publisher._published_since_fault = False
                publisher._fault_began_monotonic = publisher._monotonic_clock()
            if publisher._epoch != publish_epoch:
                return
            publisher._last_error = safe
            publisher._queued_unread_retry = None
            expires = publisher._snapshot.get("expires_at_ms") if publisher._snapshot else None
            if not (publisher._acked and isinstance(expires, int) and expires > int(publisher._wall_clock() * 1_000)):
                publisher._acked = False
            publisher._failure_count += 1
            if timing is not None and timing[0] == publisher._failure_count:
                _, delay, jitter = timing
                revive_due = publisher._note_publish_failure_locked(recovery)
            else:
                # A lost plan cannot authorize a restart or an immediate retry.
                delay = max(RESIDENT_NUDGE_MIN_INTERVAL_SECONDS, publisher._poll_interval_seconds)
                jitter = 0.0
                revive_due = False
            publisher._retry_not_before_monotonic = publisher._monotonic_clock() + delay + jitter
            publisher._condition.notify_all()
        if revive_due:
            publisher._start_resident_revival()

    def _note_publish_failure_locked(self, plan: ResidentRecoveryPlan | None) -> bool:
        """Apply only a matching native recovery receipt under the publisher lock."""

        publisher = cast("NativePolicySnapshotPublisher", self)
        if (
            plan is None
            or plan.previous_streak != publisher._resident_failure_streak
            or plan.previous_attempts != publisher._resident_revive_attempts
        ):
            return False
        publisher._resident_failure_streak = plan.next_streak
        cooldown = plan.cooldown_seconds
        if cooldown is None:
            return False
        now = publisher._monotonic_clock()
        last = publisher._last_revive_monotonic
        if last is not None and now - last < cooldown:
            return False
        publisher._last_revive_monotonic = now
        publisher._resident_revive_attempts += 1
        return True

    def _note_resident_acknowledged_locked(self) -> None:
        """An acknowledgement ends the failure run and refills the revival budget."""

        publisher = cast("NativePolicySnapshotPublisher", self)
        publisher._resident_failure_streak = 0
        publisher._queued_unread_retry = None
        publisher._published_since_fault = True
        publisher._resident_revive_attempts = 0

    def _start_resident_revival(self) -> threading.Thread | None:
        """Lift the respawn pacing off the publisher thread, then retry at once."""

        publisher = cast("NativePolicySnapshotPublisher", self)

        def revive() -> None:
            reviver = publisher._resident_reviver
            try:
                if reviver is None:
                    from .native_resident_revival import revive_native_resident

                    reviver = revive_native_resident
                if not reviver(publisher.guard_home):
                    logger.info("native resident revival did not bring the resident back")
            except (OSError, RuntimeError, TypeError, ValueError) as error:
                logger.warning("native resident revival failed: %s", type(error).__name__)
            finally:
                publisher.nudge_retry(force=True)

        thread = threading.Thread(target=revive, name="hol-guard-native-resident-revival", daemon=True)
        thread.start()
        return thread


__all__ = [
    "RESIDENT_NUDGE_MIN_INTERVAL_SECONDS",
    "NativePolicySnapshotResidentRecoveryMixin",
]


class NativePolicySnapshotRetryError(NativePolicySnapshotError):
    def __init__(
        self, code: str, timing: tuple[int, float, float], recovery: ResidentRecoveryPlan | None = None
    ) -> None:
        super().__init__(code)
        self.timing = timing
        self.recovery = recovery

    @classmethod
    def from_receipt(cls, code: str, value: object, recovery: object = None) -> NativePolicySnapshotRetryError | None:
        if not isinstance(value, list) or len(value) != 3:
            return None
        count, delay, jitter = value
        if (
            type(count) is int
            and count > 0
            and type(delay) in (int, float)
            and 0 < delay <= 5.0
            and type(jitter) in (int, float)
            and 0 <= jitter <= 0.1
        ):
            return cls(code, (count, float(delay), float(jitter)), _resident_recovery_plan(recovery))
        return None


def _resident_recovery_plan(value: object) -> ResidentRecoveryPlan | None:
    if not isinstance(value, list) or len(value) != 4:
        return None
    streak, attempts, next_streak, cooldown = value
    if (
        type(streak) is int
        and streak >= 0
        and type(attempts) is int
        and attempts >= 0
        and type(next_streak) is int
        and next_streak in (0, streak + 1)
        and (cooldown is None or (type(cooldown) is int and 1 <= cooldown <= 120 and next_streak > 0))
    ):
        return ResidentRecoveryPlan(streak, attempts, next_streak, cooldown)
    return None
