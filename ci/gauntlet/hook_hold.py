"""Hold Guard's service without a gap while the lane waits to break the hook of the next call.

``HookHunt`` looks at the hook processes a few times in a tenth of a second. That is slow enough for the
next hook to start, or for a replacement of the held service to answer it, between two looks. Then the
hook ends before it is hit, and the one after it can be hit in its place. Here a second thread looks only
at the service records and at the hook that was hit, which takes next to no time, and holds at once.

``ServiceHunt`` breaks the service itself instead of the hook, and needs the same steady hold.
"""

from __future__ import annotations

import os
import signal
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import hook_fault_cases
from .hook_fault_cases import HookHunt
from .service_absence import AbsenceWatch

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


class ServiceHunt(SteadyHookHunt):
    """Break the service instead of the hook, once each of the next two hook calls waits for it.

    The service is held still before each of the two starts, as for a hook, so a quick answer cannot end
    the call before it is hit. It may be replaced, and the replacement is left alone until the first call
    is over. A frozen one never goes on, and from then on neither does any replacement.
    """

    def __init__(self, guard_home: Path, *, frozen: bool):
        """Hold the fixture's Guard home and what happens to its service."""
        super().__init__(guard_home, signal.SIGKILL)
        self._frozen = frozen
        self._strikes = 0
        self._absence = AbsenceWatch(
            guard_home, lambda: hook_fault_cases.services(guard_home), self._hooks, frozen=frozen
        )

    def finish(self) -> dict[str, Any]:
        """Also say whether the second hook ran while no service was left that could answer it."""
        # First, while a service that was held still is not yet let go.
        try:
            seen = self._absence.finish()
        finally:
            # A look that fails must not leave a frozen service held.
            broken = super().finish()
        return {**broken, **seen}

    def _hold(self) -> None:
        # Guard pauses new starts when replacements freeze as well, and then it stops the next call at
        # once, before its hook can be hit. So only the call that must be stopped meets no live service.
        with self._lock:
            if not (self._frozen and self._strikes == 1 and self._struck and _exists(self._struck)):
                super()._hold()

    def _strike(self, pid: int) -> None:
        with self._lock:
            first = not self._strikes
            watch = first and self._absence.recognizes(hook_fault_cases.services(self._guard_home) & self._held)
            if not self._frozen:
                for service in self._held:
                    hook_fault_cases.send_signal(service, signal.SIGKILL)
            if watch:
                self._absence.start(pid, set(self._held))
            if not self._frozen:
                self._held = set()
            self._struck = pid
            self._strikes += 1

    def _release(self) -> None:
        while self._frozen and self._held and not self._stop.wait(0.05):
            self._hold()
        with self._lock:  # The keeper may still add a service.
            if self._frozen and self._hit:
                # The lane reads Guard's store next, and a service frozen this long is not trusted again.
                for pid in self._held:
                    hook_fault_cases.send_signal(pid, signal.SIGKILL)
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
