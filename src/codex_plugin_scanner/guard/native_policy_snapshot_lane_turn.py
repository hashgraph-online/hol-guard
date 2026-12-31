"""One publisher at a time between binding the Windows direct lane and opening it.

The daemon runs two lasting publishers, one per worker process. Seconds can
pass between the push that binds a publication to the resident and the ACK file
that opens the lane. If the other publisher binds in between, the resident
refuses the first ACK as stale. After a policy change both publish at once, so
each could displace the other and leave no lane at all.

The turn is an advisory file lock, so the system frees it when a holder exits.
It only orders publications. The resident still checks every binding and ACK,
and a publisher that cannot get the turn publishes without it.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from contextlib import AbstractContextManager
from pathlib import Path

from .advisory_lock_handoff import hold_advisory_file_lock

LANE_TURN_LOCK_NAME = "native-direct-lane-turn.lock"
# From binding to ACK, 13 seconds were measured on a loaded Windows machine.
LANE_TURN_WAIT_SECONDS = 20.0
_POLL_SECONDS = 0.05


class LaneTurn:
    """This publisher's place in the order of publications for one Guard home."""

    def __init__(self, guard_home: Path) -> None:
        self._path = guard_home / LANE_TURN_LOCK_NAME
        self._held: AbstractContextManager[None] | None = None

    @property
    def mine(self) -> bool:
        return self._held is not None

    def _try(self) -> AbstractContextManager[None] | None:
        lock = hold_advisory_file_lock(
            path=self._path, timeout_seconds=0.0, poll_seconds=0.0, timeout_message="native_direct_lane_turn_busy"
        )
        try:
            lock.__enter__()
        except TimeoutError:
            return None
        return lock

    def take(self, *, wait_seconds: float, give_up: Callable[[], bool]) -> bool:
        """Take the turn, waiting for its holder no longer than allowed."""

        deadline = time.monotonic() + wait_seconds
        while not self.mine:
            try:
                self._held = self._try()
            except OSError:
                return False
            if self.mine:
                break
            if time.monotonic() >= deadline or give_up():
                return False
            time.sleep(_POLL_SECONDS)
        return True

    def release(self) -> None:
        held, self._held = self._held, None
        if held is not None:
            held.__exit__(None, None, None)

    def busy(self) -> bool:
        """Whether another publisher is between its binding and its ACK.

        An unreadable lock counts as busy, so the caller waits as long as it
        would for a publisher it cannot see.
        """

        if self.mine:
            return False
        try:
            free = self._try()
        except OSError:
            return True
        if free is None:
            return True
        free.__exit__(None, None, None)
        return False


__all__ = ["LANE_TURN_LOCK_NAME", "LANE_TURN_WAIT_SECONDS", "LaneTurn"]
