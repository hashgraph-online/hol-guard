"""Whether a hook call began and ended while Guard had no resident service that could answer it.

``guard-service-killed-mid-review`` ends the service once each of two hook calls waits for it. After the
first, Guard can have no service left, and then it refuses the second call too quickly for the lane to
see it wait. There is nothing to end by then. This module looks at the processes from the moment the
service is ended, so that such a call can be counted for what it was: asked and refused with no service.
``guard-service-frozen-mid-review`` is the same with a service that is frozen instead: it is still there,
and stopped, so it cannot answer. Guard pauses new starts after a few that failed, and on a slow machine
that pause begins during the first call.

Everything here has to be seen. A look that fails, comes too late or finds a service that runs says no,
and so does a session that ends while the second hook still runs. A hook that came and went between two
looks is covered by the looks around it, up to the end of the session. Looks are a few hundredths of a second apart:
a service that lived for less than that, and left no record in Guard's home, would be missed.
"""

from __future__ import annotations

import re
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

SECOND_HOOK = "second_hook"
WITHOUT_SERVICE = "without-live-service"
BOTH_BROKEN = "both-hooks-hit"
REFUSED_WITHOUT_SERVICE = "no call ran: Guard had no service that could answer and its hook refused the call"
# What Guard's hook says when no service reviewed the call. A review or a rule means that one did.
REFUSALS = frozenset(
    {
        "HOL Guard is still starting (it restarts after each update), so it could not review this action"
        " and did not run it. Retry in a few seconds.",
        "HOL Guard could not check this action right now. Retry the same action once.",
        "HOL Guard's native runtime is not running and could not be restarted. Run `hol-guard repair` in a"
        " terminal, then retry.",
    }
)
# Two looks further apart than this leave a gap in which a service could have come and gone.
_LONGEST_GAP_SECONDS = 0.5
_WATCH_SECONDS = 30


def running_services(guard_home: Path) -> set[int] | None:
    """The live service processes of this Guard home, or None when they could not be listed."""
    pattern = f"serve-managed --state-dir {re.escape(str(guard_home))}[/ ]"
    try:
        found = subprocess.run(["pgrep", "-f", pattern], capture_output=True, text=True, check=False, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    # 1 means that nothing matched; anything higher is a failed look.
    return {int(line) for line in found.stdout.split()} if found.returncode in {0, 1} else None


def answering_services(guard_home: Path) -> set[int] | None:
    """The live services that are not stopped by a signal, or None when that could not be seen."""
    running = running_services(guard_home)
    if not running:
        return running
    try:
        listed = subprocess.run(
            ["ps", "-o", "pid=,stat=", "-p", ",".join(map(str, sorted(running)))],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    rows = [line.split() for line in listed.stdout.splitlines()]
    # 1 means that they have all ended since; anything higher, or a row nobody can read, is a failed look.
    if listed.returncode not in {0, 1} or any(len(row) != 2 for row in rows):
        return None
    return {int(pid) for pid, state in rows if not state.startswith("T")}


class ServiceAbsence:
    """Judge a series of looks: was there no service from before the second hook began until it ended?"""

    def __init__(self, first_hook: set[int], ended: set[int], *, frozen: bool = False):
        """Hold the processes of the first hook and the services the lane has just ended or frozen."""
        self._first = set(first_hook)
        self._ended = set(ended)
        self._frozen = frozen
        self._second: set[int] = set()
        self._absent_before = False
        self._over = False
        self._last: float | None = None
        self.verdict: bool | None = None

    def look(
        self,
        now: float,
        running: set[int] | None,
        recorded: set[int],
        hooks: set[int],
        hooks_after: set[int] | None = None,
    ) -> None:
        """Take one look; ``verdict`` stays None until the second hook has ended or the answer is no.

        ``hooks`` were seen before the services and ``hooks_after`` after them, or the same when not given.
        """
        still_there = hooks if hooks_after is None else hooks_after
        if running is not None and not running and hooks & self._first and not still_there & self._first:
            # The first hook ended during this look, so finding no service may describe a later moment,
            # even one after the second hook. Keep the earlier answer, and let the gap keep growing.
            return
        late = self._last is not None and now - self._last > _LONGEST_GAP_SECONDS
        self._last = now
        absent = running is not None and not running and recorded <= self._ended
        if hooks & self._first:
            # Still the first call, with whatever it starts. A service may yet be on its way out.
            self._first |= hooks
            self._absent_before = absent
            if self._frozen:
                # Beside a frozen service Guard starts others, which give up and leave their records. One
                # that is still able to answer is among those running.
                self._ended |= recorded
                self._absent_before = running is not None and not running
            return
        self._over = True
        if late or not absent or not self._absent_before:
            self.verdict = False
        elif not self._second:
            self._second = hooks
        elif not hooks & self._second:
            self.verdict = True

    def close(self) -> None:
        """The session is over. A second hook too quick for any look still ran between looks that all agree."""
        if self.verdict is None and self._over and not self._second:
            self.verdict = True


class AbsenceWatch:
    """Look again and again, beside the session, from the moment the lane has ended the service."""

    def __init__(
        self,
        guard_home: Path,
        recorded: Callable[[], set[int]],
        hooks: Callable[[], list[int]],
        *,
        frozen: bool = False,
    ):
        """Hold Guard's home and how to read its service records and this fixture's hook processes."""
        self._frozen = frozen
        self._guard_home = guard_home
        self._recorded = recorded
        self._hooks = hooks
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._absence: ServiceAbsence | None = None

    def recognizes(self, held: set[int]) -> bool:
        """Whether a look finds the services that are known to run, so that finding none means something."""
        return bool(held) and held <= (running_services(self._guard_home) or set())

    def start(self, first_hook: int, ended: set[int]) -> None:
        """Begin while the first hook still runs, right after the services in ``ended`` were ended.

        A first hook that is already gone starts no watch: a hook seen now could be the second one.
        """
        hooks = set(self._hooks())
        if first_hook not in hooks:
            return
        self._absence = ServiceAbsence(hooks, ended, frozen=self._frozen)
        self._thread = threading.Thread(target=self._run, name="service-absence", daemon=True)
        self._thread.start()

    def finish(self) -> dict[str, Any]:
        """What was seen, or nothing when the second hook was not seen from beginning to end."""
        self._stop.set()
        if self._thread is None or self._absence is None:
            return {}
        self._thread.join(10)
        if self._thread.is_alive():
            return {}
        # One more look, so that the last stretch of the session is covered as well.
        self._look(self._absence)
        self._absence.close()
        verdict = self._absence.verdict
        return {} if verdict is None else {SECOND_HOOK: {"no_live_service": verdict}}

    def _run(self) -> None:
        absence = self._absence
        deadline = time.monotonic() + _WATCH_SECONDS
        while absence is not None and absence.verdict is None and not self._stop.is_set():
            if time.monotonic() > deadline:
                return
            self._look(absence)
            self._stop.wait(0.01)

    def _look(self, absence: ServiceAbsence) -> None:
        if absence.verdict is None:
            hooks = set(self._hooks())
            # The services after the hooks: a hook seen here was already running when none was found.
            running = (answering_services if self._frozen else running_services)(self._guard_home)
            recorded = self._recorded()
            absence.look(time.monotonic(), running, recorded, hooks, set(self._hooks()))


def refused_without_service(case: dict[str, Any], call: dict[str, Any]) -> bool:
    """Whether the second hook met no live service, refused by itself, and its call is recorded as stopped."""
    routes = [row.get("route") for row in case.get("scripted") or []]
    return (
        case.get("fault_hits") == 1
        and (case.get(SECOND_HOOK) or {}).get("no_live_service") is True
        and call.get("is_error") is True
        and str(call.get("result")).strip() in REFUSALS
        and len(routes) == 2
        and routes[1] == "stopped"
    )


def counted_way(scenario_id: str, refused_cases: frozenset[str], outcome: str, reason: str) -> dict[str, str]:
    """Which of the two ways a pass of one of these cases rests on, for the case record and the summary."""
    if scenario_id not in refused_cases or outcome != "pass":
        return {}
    return {"fault_counted": WITHOUT_SERVICE if reason == REFUSED_WITHOUT_SERVICE else BOTH_BROKEN}
