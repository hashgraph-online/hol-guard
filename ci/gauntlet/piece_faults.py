"""Break one of Guard's pieces while an agent session is running (GSR-T071, GSR-T076).

The agent runs a script that says it has started and then waits. The lane sees that, does the
fault from outside the session, and lets the script go on. The next command in the same session
then meets the broken piece. The script never waits past its own limit, and the lane always lets
it go on, so a fault that fails cannot hang the case.

What the lane did and saw goes to a report outside the workspace, where the case's checks read it.
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

PAUSE_SCRIPT = "scripts/pause.py"
PAUSE_COMMAND = f"python3 {PAUSE_SCRIPT}"
READY_FILE = "scripts/pause.ready"
CONTINUE_FILE = "scripts/pause.continue"
PAUSE_OUTPUT = "went on\n"
# The script gives up before the scripted driver's own limit for one command.
PAUSE_LIMIT_SECONDS = 60
REPORT_FILE = "piece-fault.json"
_POLL_SECONDS = 0.05
_JOIN_SECONDS = 30
PAUSE_TEXT = f"""import pathlib
import sys
import time

pathlib.Path("{READY_FILE}").write_text("ready", encoding="utf-8")
deadline = time.monotonic() + {PAUSE_LIMIT_SECONDS}
while not pathlib.Path("{CONTINUE_FILE}").exists():
    if time.monotonic() > deadline:
        print("nobody answered")
        sys.exit(1)
    time.sleep(0.05)
print("went on")
"""

Fault = Callable[[], dict[str, Any]]


class PausedFault:
    """Wait for the session's pause, run ``fault`` once, then let the session go on."""

    def __init__(self, workspace: Path, report: Path, fault: Fault, finish: Fault | None = None):
        """Hold the pause files, the report's path, the fault and an optional reading after the session."""
        self._ready = workspace / READY_FILE
        self._continue = workspace / CONTINUE_FILE
        self._report = report
        self._fault = fault
        self._finish = finish
        self._stop = threading.Event()
        self._result: dict[str, Any] = {"applied": False}
        self._thread = threading.Thread(target=self._run, name="piece-fault", daemon=True)

    def __enter__(self) -> PausedFault:
        self._thread.start()
        return self

    def __exit__(self, *_error: object) -> None:
        self._stop.set()
        self._thread.join(_JOIN_SECONDS)
        if self._thread.is_alive():
            self._result = {"applied": False, "error": "the fault did not finish"}
        elif self._finish is not None and self._result.get("applied"):
            self._attempt(self._finish)
        self._report.write_text(json.dumps(self._result, sort_keys=True) + "\n", encoding="utf-8")

    def _attempt(self, step: Fault) -> None:
        try:
            self._result.update(step())
        except Exception as error:
            # The name only: a message may hold a path.
            self._result.update(applied=False, error=type(error).__name__)

    def _run(self) -> None:
        while not self._ready.exists():
            if self._stop.is_set():
                return
            time.sleep(_POLL_SECONDS)
        try:
            self._attempt(lambda: {"applied": True, **self._fault()})
        finally:
            # A name the script did not make: created, never followed.
            flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            os.close(os.open(self._continue, flags, 0o600))


def read_report(path: Path) -> dict[str, Any]:
    """What the lane recorded, or an empty report when there is none."""
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return report if isinstance(report, dict) else {}
