"""Fail-closed reconciliation of the inputs behind a published native snapshot."""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from typing import TYPE_CHECKING, Any, NamedTuple

from .native_guard_store import NativeGuardStoreUnavailable
from .native_policy_snapshot_constants import NativePolicySnapshotError
from .sqlite_errors import sqlite_error_is_busy_locked
from .sqlite_tuning import sqlite_operation_deadline

if TYPE_CHECKING:
    from .native_policy_snapshot_publisher import NativePolicySnapshotPublisher

logger = logging.getLogger(__name__)

# Errors a store or filesystem read can raise while another process holds the
# database. They say nothing about whether the policy changed.
_UNREADABLE_INPUT_ERRORS = (NativePolicySnapshotError, OSError, RuntimeError, ValueError, sqlite3.Error)

# The periodic recheck runs at most once a second. A pass takes tens of
# milliseconds on a fast host but over a second on a loaded or emulated one
# (Windows on ARM running x64 Python). Timed from its start, such a pass is due
# again the moment it ends, so this thread never idles and the first hook
# reviews of a session wait on it for the interpreter and the resident, past
# the hook deadline. After a slow pass, stay idle for twice its length, up to
# the cap, so the recheck takes at most a third of the thread.
_RECHECK_INTERVAL_SECONDS = 1.0
_RECHECK_IDLE_FACTOR = 2.0
_RECHECK_MAX_IDLE_SECONDS = 4.0

# Retry only ancillary unanswered reads, not a failed policy comparison.
# Hooks keep the acknowledged policy for this long at most on that path;
# one slow read may already hold it for longer.
_REREAD_BUDGET_SECONDS = 5.0
_REREAD_PAUSES_SECONDS = (0.05, 0.25)


def _same_resident_paths(left, right) -> bool:
    """True when the resident file set is unchanged.

    Matching paths with new mtimes are hook traffic, not a new resident.
    A restart adds or removes a generation path and must withdraw Watch.
    """

    return {path for path, _mtime, _size in left} == {path for path, _mtime, _size in right}


def _local_cli_revision_or_none(publisher: NativePolicySnapshotPublisher) -> int | None:
    try:
        return publisher._current_local_cli_revision()
    except _UNREADABLE_INPUT_ERRORS:
        # -1 is never a bound revision, so an unreadable one closes the lane.
        return -1


def reconcile_policy_inputs(publisher: NativePolicySnapshotPublisher) -> None:
    """Republish when a policy input moved, and treat an unreadable one as moved.

    Every check here reads the store. Under cross-process load SQLite can give
    up on a read lock with ``locking protocol`` or ``database is locked``. If
    that escaped, the publisher thread would end and no later policy edit
    would be published for the life of the process. An input that cannot be
    read may have changed, so it gets the same answer as a detected change:
    the direct lane closes, a republish is queued, and the next poll reads
    again.

    An ancillary read that gave no answer may be asked again, within a short
    budget. A failed policy comparison cannot prove the acknowledged policy
    still applies, so withdraw it before a republish rather than retrying it
    while hooks can use it.
    """

    before = publisher._input_fingerprint
    try:
        _reconcile(publisher)
    except _UNREADABLE_INPUT_ERRORS as error:
        if _may_read_again(publisher, before, error) and _read_again(publisher, before):
            return
        logger.debug("Native policy inputs could not be read; republishing", exc_info=True)
        _treat_inputs_as_changed(publisher)


def store_gave_no_answer(error: BaseException | None) -> bool:
    """Whether a read failed without an answer, so asking again may succeed."""

    if isinstance(error, NativeGuardStoreUnavailable):
        return error.reason == "native_guard_store_unavailable"
    return error is not None and sqlite_error_is_busy_locked(error)


def _may_read_again(
    publisher: NativePolicySnapshotPublisher, before: tuple[Any, Any] | None, error: BaseException
) -> bool:
    """Whether the pass only missed an answer, with nothing seen to change.

    A detected policy change has already withdrawn the acknowledgement, and a
    different resident needs a republish of its own. Neither may wait. A
    queued renewal compiles every input itself, so a repeat only delays it.
    """

    if (
        publisher._policy_unread
        or not store_gave_no_answer(error)
        or before is None
        or publisher._renewal_after_generation is not None
    ):
        return False
    try:
        # Looked at again here: the pass sampled the files before it read the
        # store, and a change since then would otherwise go unnoticed.
        current = publisher._current_input_fingerprint()
    except _UNREADABLE_INPUT_ERRORS:
        return False
    # A moved input may hold a tighter policy that nobody could read, so it is
    # never kept. Ordinary hook traffic touches the resident's files; only a
    # different set of files is another resident.
    return publisher._acked and before[0] == current[0] and _same_resident_paths(before[1], current[1])


def _read_again(publisher: NativePolicySnapshotPublisher, before: tuple[Any, Any] | None) -> bool:
    """Repeat the whole pass until it completes or the budget is spent.

    The storage deadline does not cover compiling the policy, so a timer
    ends the wait when the budget runs out while a pass is still running. It
    withdraws an enforced policy, and any policy that could not be compiled.
    Otherwise a Watch snapshot stays and is refreshed, as for any other input
    that cannot be read.
    """

    deadline = time.monotonic() + _REREAD_BUDGET_SECONDS
    epoch = publisher._epoch
    finished = False

    def expire() -> None:
        # Decided and withdrawn under one lock, so that a pass that finished
        # or a newer publish cannot slip in between. The lane has a lock of
        # its own that is taken before this one, so it closes afterwards.
        with publisher._condition:
            if finished or publisher._epoch != epoch:
                return
            _queue_republish_locked(publisher)
        publisher._close_direct_lane_ack()

    expiry = threading.Timer(_REREAD_BUDGET_SECONDS, expire)
    expiry.daemon = True
    expiry.start()
    try:
        with sqlite_operation_deadline(deadline):
            for pause in _REREAD_PAUSES_SECONDS:
                if publisher._close_event.wait(pause) or not publisher._acked or time.monotonic() >= deadline:
                    return False
                # The failed pass may have stored the new file fingerprint
                # before it could compare the policy. A full recheck compares
                # it anyway.
                publisher._reconcile_due_monotonic = publisher._monotonic_clock()
                try:
                    _reconcile(publisher)
                except _UNREADABLE_INPUT_ERRORS as error:
                    if not _may_read_again(publisher, before, error):
                        return False
                else:
                    with publisher._condition:
                        finished = time.monotonic() < deadline
                    return finished
        return False
    finally:
        expiry.cancel()


class _QueuedWatchRenewal(NamedTuple):
    epoch: int
    snapshot: dict[str, object]
    generation: int
    retry: tuple[str | None, int, float | None]


def _queued_watch_renewal(
    publisher: NativePolicySnapshotPublisher,
) -> _QueuedWatchRenewal | None:
    """Capture pending work, not authority to keep an acknowledged policy."""
    with publisher._condition:
        snapshot = publisher._snapshot
        generation = snapshot.get("generation") if snapshot is not None else None
        if (
            publisher._closed
            or not publisher._acked
            or publisher._policy_unread
            or snapshot is None
            or snapshot.get("mode") != "observe"
            or type(generation) is not int
            or generation <= 0
            or publisher._renewal_after_generation != generation
        ):
            return None
        return _QueuedWatchRenewal(
            publisher._epoch,
            snapshot,
            generation,
            (publisher._last_error, publisher._failure_count, publisher._retry_not_before_monotonic),
        )


def _withdraw_keeping_queued_renewal(
    publisher: NativePolicySnapshotPublisher,
    queued: _QueuedWatchRenewal | None,
) -> bool:
    """A later unread input revokes the ACK, even after a good comparison.

    A still-queued renewal compiles all inputs itself. Keep its existing
    backoff rather than resetting it; the epoch fences any older publication.
    This does not preserve Watch readiness or authorize an old snapshot.
    """
    if queued is None:
        return False
    epoch, snapshot, generation, retry = queued
    with publisher._condition:
        if (
            publisher._closed
            or not publisher._acked
            or publisher._epoch != epoch
            or publisher._snapshot is not snapshot
            or snapshot.get("generation") != generation
            or snapshot.get("mode") != "observe"
            or publisher._renewal_after_generation != generation
        ):
            return False
        publisher._epoch += 1
        retirement_epoch = publisher._epoch
        # Expose withdrawal before either the publication or direct-file
        # lock can wait on evidence shutdown. A pending retirement fences
        # publication admission, epoch recapture and the final ACK commit.
        publisher._queued_watch_retirement_epoch = retirement_epoch
        publisher._acked_value = False
        publisher._renewal_due_monotonic = None
        publisher._queued_unread_retry = None
        if (
            retry[0] == "native_policy_snapshot_runtime_unavailable"
            and retry[1] > 0
            and retry[2] is not None
            and retry == (publisher._last_error, publisher._failure_count, publisher._retry_not_before_monotonic)
        ):
            # A bounded waiter can see the queued recovery, but its nudge
            # must still be allowed to advance the exact old retry timer.
            publisher._last_error = None
            publisher._queued_unread_retry = (retirement_epoch, generation, retry[1], retry[2])
        publisher._condition.notify_all()
    # Ordinarily this is the publishing worker, and no publication is in
    # flight. Do not wait for evidence flushing to release its lock: even
    # a failed earlier POSIX unlink must be retried now. The pending epoch
    # above prevents a publication arriving meanwhile from committing.
    publish_lock = publisher._direct_evidence_publish_lock
    acquired = publish_lock.acquire(blocking=False)
    completed = False
    try:
        # Both existing physical retirement steps remain under _ACK_LOCK.
        publisher._acked = False
        publisher._close_direct_lane_ack()
        completed = True
    finally:
        with publisher._condition:
            if publisher._queued_watch_retirement_epoch == retirement_epoch:
                publisher._queued_watch_retirement_epoch = None
                if completed:
                    publisher._policy_unread = False
        if acquired:
            publish_lock.release()
        # A nudge during physical retirement can move the retry timer, but
        # the worker is not awakened until the old file retirement settles.
        publisher._publish_event.set()
    return True


def _reconcile(publisher: NativePolicySnapshotPublisher) -> None:
    compared_renewal = None
    fingerprint = publisher._current_input_fingerprint()
    # Registering a workspace clears the field from another thread, so the
    # comparisons share one read of it. An error here would end this thread.
    previous = publisher._input_fingerprint
    if previous is None:
        publisher._input_fingerprint = fingerprint
    elif fingerprint[1] != previous[1]:
        publisher._accept_resident_fingerprint(fingerprint)
    elif fingerprint[0] != previous[0]:
        previous_inputs = dict(previous[0])
        current_inputs = dict(fingerprint[0])
        changed_paths = {
            path
            for path in previous_inputs.keys() | current_inputs.keys()
            if previous_inputs.get(path) != current_inputs.get(path)
        }
        publisher._input_fingerprint = fingerprint
        queued = _queued_watch_renewal(publisher)
        if publisher._policy_input_changed(changed_paths):
            publisher._republish_preserving_watch()
        else:
            compared_renewal = queued
    started = publisher._monotonic_clock()
    if started >= publisher._reconcile_due_monotonic:
        publisher._reconcile_due_monotonic = started + _RECHECK_INTERVAL_SECONDS
        scope_entered = False
        try:
            # These checks make about ten store reads per pass. A read outside
            # a scope opens its own connection and parses the whole schema, so
            # the pass shares one connection.
            with publisher.store.connection_scope():
                scope_entered = True
                if publisher._policy_input_changed():
                    publisher._republish_preserving_watch()
                # A changed rule (such as an MCP server allowed in the
                # approval center) only lives in the database, which is a
                # hint-only input, so nothing else republishes. Without this
                # the lane stays closed until the lease renews and the MCP
                # relay refuses calls as still warming.
                if publisher._recheck_direct_lane_local_cli(_local_cli_revision_or_none(publisher)):
                    publisher._rebind_direct_lane()
                publisher._recheck_direct_lane_review_facts()
                publisher._recheck_direct_lane_structured_output()
                publisher._recheck_direct_lane_mcp_relay()
                publisher._recheck_direct_lane_saved_state()
        except _UNREADABLE_INPUT_ERRORS:
            if not scope_entered:
                # No policy comparison was possible when the scope could not open.
                publisher._policy_unread = True
                if _withdraw_keeping_queued_renewal(publisher, compared_renewal):
                    logger.debug("Native policy inputs could not be read; republishing", exc_info=True)
                    return
            raise
        finally:
            _schedule_next_recheck(publisher, started)


def _schedule_next_recheck(publisher: NativePolicySnapshotPublisher, started: float) -> None:
    finished = publisher._monotonic_clock()
    idle = min((finished - started) * _RECHECK_IDLE_FACTOR, _RECHECK_MAX_IDLE_SECONDS)
    publisher._reconcile_due_monotonic = max(started + _RECHECK_INTERVAL_SECONDS, finished + idle)


def _treat_inputs_as_changed(publisher: NativePolicySnapshotPublisher) -> None:
    publisher._close_direct_lane_ack()
    with publisher._condition:
        _queue_republish_locked(publisher)


def _queue_republish_locked(publisher: NativePolicySnapshotPublisher) -> None:
    if publisher._policy_unread:
        # The policy itself could not be compared. Neither Watch nor a queued
        # renewal is a reason to keep serving it.
        publisher._policy_unread = False
        if publisher._acked:
            publisher.request_publish()
    elif publisher._acked and publisher._renewal_after_generation is None:
        # A pending publish compiles every input from scratch. Requeueing it
        # on each failed poll would reset its retry backoff.
        publisher._republish_preserving_watch()
