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

import hashlib
import logging
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple, cast

from .native_approval_errors import NATIVE_RESIDENT_LIFECYCLE_ERROR_CODES
from .native_policy_snapshot_codec import _canonical_json_bytes_v3, _strict_json_loads_v3
from .native_policy_snapshot_constants import (
    _PUBLISH_RETRY_MAX_SECONDS,
    _TRANSIENT_PUBLISH_RETRY_MAX_SECONDS,
    TRANSIENT_PUBLICATION_ERRORS,
)

if TYPE_CHECKING:
    from .native_policy_snapshot_publisher import NativePolicySnapshotPublisher
    from .native_policy_snapshot_publisher_transport import NativePolicySnapshotRetryError
    from .native_runtime import NativeRuntimeStatus

# Consecutive resident failures before the publisher asks for a revival.
RESIDENT_REVIVE_FAILURE_STREAK = 3
# A revival that did not help is not repeated inside this window.
RESIDENT_REVIVE_COOLDOWN_SECONDS = 30.0
# Revivals attempted without a single acknowledgement in between. A resident
# that keeps crash-looping through this many revivals has a cause a restart
# cannot clear (a broken binary, a bad state directory), so the crash-loop
# backoff is left in place and `hol-guard repair` is the way forward.
RESIDENT_REVIVE_MAX_ATTEMPTS = 3
# Waiting hooks cannot start publish attempts faster than this.
RESIDENT_NUDGE_MIN_INTERVAL_SECONDS = 0.5

logger = logging.getLogger(__name__)

_RESIDENT_CODE_PREFIXES = ("native_client_", "native_frame_", "native_resident_")
_RETRY_COMMAND_FEATURE = "native-policy-snapshot-publication-retry-v1"
_RETRY_PLAN_TIMEOUT_SECONDS = 0.15


class ResidentRecoveryPlan(NamedTuple):
    previous_streak: int
    previous_attempts: int
    next_streak: int
    cooldown_seconds: int | None


def is_resident_class_error(code: object) -> bool:
    """True for a failure of the resident transport rather than of the policy."""

    return isinstance(code, str) and (
        code in NATIVE_RESIDENT_LIFECYCLE_ERROR_CODES or code.startswith(_RESIDENT_CODE_PREFIXES)
    )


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
    from .native_policy_snapshot_publisher_transport import NativePolicySnapshotRetryError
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
    _last_attempt_monotonic: float | None = None
    _last_revive_monotonic: float | None = None
    _resident_revive_attempts: int = 0
    _resident_reviver: Callable[[Path], bool] | None = None
    _retry_probe: threading.Thread | None = None

    def _init_resident_recovery(self, reviver: Callable[[Path], bool] | None = None) -> None:
        self._resident_failure_streak = 0
        self._last_attempt_monotonic = None
        self._last_revive_monotonic = None
        self._resident_revive_attempts = 0
        self._resident_reviver = reviver
        self._retry_probe = None

    def resident_failure_streak(self) -> int:
        """Consecutive resident failures since the last acknowledgement."""

        publisher = cast("NativePolicySnapshotPublisher", self)
        with publisher._condition:
            return publisher._resident_failure_streak

    def nudge_retry(self, *, force: bool = False) -> bool:
        """Pull the next publish attempt forward for a caller that is waiting.

        Returns True when an attempt was queued. Attempts are rate limited so a
        burst of hooks cannot turn one hung resident into a connection storm,
        and nothing is queued for a failure a retry cannot clear.
        """

        from .native_policy_snapshot_constants import POLICY_SNAPSHOT_UNRECOVERABLE_ERRORS

        publisher = cast("NativePolicySnapshotPublisher", self)
        with publisher._condition:
            # No error yet means the first attempt is still in flight; a retry
            # then adds nothing and would only publish twice.
            if publisher._closed or publisher._acked or publisher._last_error is None:
                return False
            if publisher._last_error in POLICY_SNAPSHOT_UNRECOVERABLE_ERRORS:
                return False
            now = publisher._monotonic_clock()
            last = publisher._last_attempt_monotonic
            if not force and last is not None and now - last < RESIDENT_NUDGE_MIN_INTERVAL_SECONDS:
                return False
            retry_at = publisher._retry_not_before_monotonic
            if retry_at is not None and retry_at > now:
                publisher._retry_not_before_monotonic = now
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
        worker_failure: bool = False,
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
        receipt = None
        if worker_failure and (retry_timing is None or resident_recovery is None or safe != error):
            with publisher._condition:
                if publish_epoch is None:
                    publish_epoch = publisher._epoch
                if publisher._closed or publisher._epoch != publish_epoch:
                    return
            receipt = self._plan_worker_retry(safe)
        with publisher._condition:
            if publish_epoch is not None and (publisher._closed or publisher._epoch != publish_epoch):
                return
            publisher._last_error = safe
            expires = publisher._snapshot.get("expires_at_ms") if publisher._snapshot else None
            if not (publisher._acked and isinstance(expires, int) and expires > int(publisher._wall_clock() * 1_000)):
                publisher._acked = False
            publisher._failure_count += 1
            timing = retry_timing if safe == error else None
            recovery = resident_recovery if safe == error else None
            if receipt is not None and receipt.timing[0] == publisher._failure_count:
                timing = timing or receipt.timing
                recovery = recovery or receipt.recovery
            revive_due = publisher._note_publish_failure_locked(safe, recovery)
            if timing is not None and timing[0] == publisher._failure_count:
                _, delay, jitter = timing
            else:
                delay = min(
                    _TRANSIENT_PUBLISH_RETRY_MAX_SECONDS
                    if safe in TRANSIENT_PUBLICATION_ERRORS
                    else _PUBLISH_RETRY_MAX_SECONDS,
                    publisher._poll_interval_seconds * (2 ** min(publisher._failure_count - 1, 5)),
                )
                retry_seed = hashlib.sha256(f"{publisher._failure_count}:{safe}".encode("ascii")).digest()
                retry_fraction = int.from_bytes(retry_seed[:2], "big") / float(1 << 16)
                jitter = min(0.1, publisher._poll_interval_seconds * 0.25) * retry_fraction
            publisher._retry_not_before_monotonic = publisher._monotonic_clock() + delay + jitter
            publisher._condition.notify_all()
        if revive_due:
            publisher._start_resident_revival()

    def _note_publish_failure_locked(self, code: str, plan: ResidentRecoveryPlan | None = None) -> bool:
        """Count a failure under the publisher lock; True when a revival is due."""

        publisher = cast("NativePolicySnapshotPublisher", self)
        if (
            plan is not None
            and plan.previous_streak == publisher._resident_failure_streak
            and plan.previous_attempts == publisher._resident_revive_attempts
        ):
            publisher._resident_failure_streak = plan.next_streak
            cooldown = plan.cooldown_seconds
        else:
            # Older runtimes and failures outside the native exchange still
            # need a decision. An answered transport ends the failure run.
            publisher._resident_failure_streak = (
                publisher._resident_failure_streak + 1 if is_resident_class_error(code) else 0
            )
            cooldown = (
                RESIDENT_REVIVE_COOLDOWN_SECONDS
                if publisher._resident_failure_streak >= RESIDENT_REVIVE_FAILURE_STREAK
                and publisher._resident_revive_attempts < RESIDENT_REVIVE_MAX_ATTEMPTS
                else None
            )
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
    "RESIDENT_REVIVE_COOLDOWN_SECONDS",
    "RESIDENT_REVIVE_FAILURE_STREAK",
    "RESIDENT_REVIVE_MAX_ATTEMPTS",
    "NativePolicySnapshotResidentRecoveryMixin",
    "is_resident_class_error",
]
