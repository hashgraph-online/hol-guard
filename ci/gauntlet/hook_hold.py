"""Hold Guard's service without a gap while the lane waits to break the hook of the next call.

``HookHunt`` looks at the hook processes a few times in a tenth of a second. That is slow enough for the
next hook to start, or for a replacement of the held service to answer it, between two looks. Then the
hook ends before it is hit, and the one after it can be hit in its place. Here a second thread looks only
at the service records and at the hook that was hit, which takes next to no time, and holds at once.
"""

from __future__ import annotations

import os
import signal
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .hook_fault_cases import HookHunt

_LOOK_SECONDS = 0.005


class SteadyHookHunt(HookHunt):
    """A ``HookHunt`` whose service, and any replacement, is held as soon as it may answer the next hook."""

    def __init__(self, guard_home: Path, number: int):
        """Hold the fixture's Guard home and the signal for the hooks."""
        super().__init__(guard_home, number)
        self._lock = threading.RLock()
        self._struck: int | None = None
        self._over = threading.Event()

    def _run(self) -> None:
        keeper = threading.Thread(target=self._keep, name="service-hold", daemon=True)
        keeper.start()
        try:
            super()._run()
        finally:
            self._over.set()
            keeper.join()
            self._release()

    def _keep(self) -> None:
        while not self._over.wait(_LOOK_SECONDS):
            with self._lock:
                # While the hook that was hit is still there, the service goes on, as in ``HookHunt``.
                if self._held or self._struck is None or not _exists(self._struck):
                    self._hold()

    def _strike(self, pid: int) -> None:
        with self._lock:
            super()._strike(pid)
            self._struck = pid

    def _hold(self) -> None:
        with self._lock:
            super()._hold()

    def _release(self) -> None:
        with self._lock:
            super()._release()


def steady_hunt(guard_home: Path, *, kill: bool) -> tuple[Callable[[], dict[str, Any]], Callable[[], dict[str, Any]]]:
    """What to do at the pause and after the session, to end or to stall the next two hooks."""
    hunt = SteadyHookHunt(guard_home, signal.SIGKILL if kill else signal.SIGSTOP)
    return hunt.start, hunt.finish


def _exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True
