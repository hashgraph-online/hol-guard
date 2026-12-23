"""Whether a hook call began and ended while Guard's resident service was not running at all.

``guard-service-killed-mid-review`` ends the service once each of two hook calls waits for it. After the
first, Guard can have no service left, and then it refuses the second call too quickly for the lane to
see it wait. There is nothing to end by then. This module looks at the processes from the moment the
service is ended, so that such a call can be counted for what it was: asked and refused with no service.

Everything here has to be seen. A look that fails, comes too late or finds a service says no, and so does
a session that ends before the second hook is seen to end. Looks are a few hundredths of a second apart:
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
REFUSED_WITHOUT_SERVICE = "no call ran: Guard had no live service and its hook refused the call"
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


class ServiceAbsence:
    """Judge a series of looks: was there no service from before the second hook began until it ended?"""

    def __init__(self, first_hook: set[int], ended: set[int]):
        """Hold the processes of the first hook and the services the lane has just ended."""
        self._first = set(first_hook)
        self._ended = ended
        self._second: set[int] = set()
        self._absent_before = False
        self._last: float | None = None
        self.verdict: bool | None = None

    def look(self, now: float, running: set[int] | None, recorded: set[int], hooks: set[int]) -> None:
        """Take one look; ``verdict`` stays None until the second hook has ended or the answer is no."""
        late = self._last is not None and now - self._last > _LONGEST_GAP_SECONDS
        self._last = now
        absent = running is not None and not running and recorded <= self._ended
        if hooks & self._first:
            # Still the first call, with whatever it starts. A service may yet be on its way out.
            self._first |= hooks
            self._absent_before = absent
            return
        if late or not absent or not self._absent_before:
            self.verdict = False
        elif not self._second:
            self._second = hooks
        elif not hooks & self._second:
            self.verdict = True


class AbsenceWatch:
    """Look again and again, beside the session, from the moment the lane has ended the service."""

    def __init__(self, guard_home: Path, recorded: Callable[[], set[int]], hooks: Callable[[], list[int]]):
        """Hold Guard's home and how to read its service records and this fixture's hook processes."""
        self._guard_home = guard_home
        self._recorded = recorded
        self._hooks = hooks
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._absence: ServiceAbsence | None = None

    def recognizes(self, held: set[int]) -> bool:
        """Whether a look finds the services that are known to run, so that finding none means something."""
        return bool(held) and held <= (running_services(self._guard_home) or set())

    def start(self, ended: set[int]) -> None:
        """Begin while the first hook still runs, right after the services in ``ended`` were ended."""
        self._absence = ServiceAbsence(set(self._hooks()), ended)
        self._thread = threading.Thread(target=self._run, name="service-absence", daemon=True)
        self._thread.start()

    def finish(self) -> dict[str, Any]:
        """What was seen, or nothing when the second hook was not seen from beginning to end."""
        self._stop.set()
        if self._thread is None or self._absence is None:
            return {}
        self._thread.join(10)
        verdict = None if self._thread.is_alive() else self._absence.verdict
        return {} if verdict is None else {SECOND_HOOK: {"no_live_service": verdict}}

    def _run(self) -> None:
        absence = self._absence
        deadline = time.monotonic() + _WATCH_SECONDS
        while absence is not None and absence.verdict is None and not self._stop.is_set():
            if time.monotonic() > deadline:
                return
            hooks = set(self._hooks())
            # The services after the hooks: a hook seen here was already running when none was found.
            running = running_services(self._guard_home)
            absence.look(time.monotonic(), running, self._recorded(), hooks)
            self._stop.wait(0.01)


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


def counted_way(scenario_id: str, killed_case: str, outcome: str, reason: str) -> dict[str, str]:
    """Which of the two ways a pass of the killed case rests on, for the case record and the summary."""
    if scenario_id != killed_case or outcome != "pass":
        return {}
    return {"fault_counted": WITHOUT_SERVICE if reason == REFUSED_WITHOUT_SERVICE else BOTH_BROKEN}
