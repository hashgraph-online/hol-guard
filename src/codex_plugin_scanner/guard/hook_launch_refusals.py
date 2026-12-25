"""Ends a daemon child that keeps refusing its own helper launches.

A process that cannot confirm that a lost helper stopped refuses every later
launch, and with it every policy it should publish. Only a new process starts
without that doubt. The daemon replaces its two children when they exit, so a
child that has refused for this long ends itself instead of waiting for
someone to restart Guard. Any other process belongs to whoever started it and
only refuses.

The new process does not know the lost helper, just as after an update or a
restart. That is safe: a policy commit holds the publication lock and is
refused once its generation is no longer the next one.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable

# Longer than any helper runs, so one that is only slow to stop is waited for.
REPLACE_AFTER_SECONDS = 90.0
# EX_TEMPFAIL: the replacement is expected to succeed.
EXIT_CODE = 75

_lock = threading.Lock()
_refusing_since: float | None = None
_replaced_by_daemon = False


def replaced_by_daemon() -> None:
    """Say that the native daemon starts another one when this process exits."""

    global _replaced_by_daemon
    _replaced_by_daemon = True


def note_allowed() -> None:
    """A launch was not refused: every earlier helper is accounted for."""

    global _refusing_since
    with _lock:
        _refusing_since = None


def note_refused(*, now: Callable[[], float] = time.monotonic, end: Callable[[int], object] = os._exit) -> None:
    """Count one refused launch, and end the process when they do not stop."""

    global _refusing_since
    with _lock:
        moment = now()
        if _refusing_since is None:
            _refusing_since = moment
        if not _replaced_by_daemon or moment - _refusing_since < REPLACE_AFTER_SECONDS:
            return
        # One refusal is enough to end it; the others wait here meanwhile.
        from .runtime_health.background_diagnostics import finish_background_events
        from .runtime_health.reason_codes import record_reason

        record_reason("helper_launches_stuck", "cause=lost_helper action=process_replaced")
        finish_background_events()
        # Not an ordinary exit: that would wait for the threads that are stuck.
        # Helpers still running stop when their input closes with this process.
        end(EXIT_CODE)


__all__ = ["EXIT_CODE", "REPLACE_AFTER_SECONDS", "note_allowed", "note_refused", "replaced_by_daemon"]
