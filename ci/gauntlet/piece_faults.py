"""Break one of Guard's pieces while an agent session is running (GSR-T071, GSR-T076).

The agent runs a script that says it has started and then waits. The lane sees that, does the
fault from outside the session, and lets the script go on. The next command in the same session
then meets the broken piece. The script never waits past its own limit, and the lane always lets
it go on, so a fault that fails cannot hang the case.

The Linux box writes to a layer of its own and copies it to the workspace when the command ends. So
the lane also looks for the script's file in that layer, and it answers by writing into a file that
is there before the box starts: the box reads that one straight from the workspace.

The Windows box runs the script in a copy of the workspace instead. The script's file is in that
copy, and so is the file it reads, so the lane answers there and leaves the workspace alone.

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
# Where the Linux box keeps the layer a running command writes to.
BOX_LAYERS = Path("/tmp")
_BOX_LAYER_FILES = "hol-guard-overlay-*/upper"
# Where the Windows box keeps the copy of the project a command runs on. The temporary folder is
# the case's own, beside its workspace, so no other case's copy is ever found there.
BOX_COPIES = Path("AppData/Local/Temp")
# One copy per command list with the sandbox switch on, one per program with it off.
_BOX_COPY_FILES = ("hol-guard-box-*/0", "hol-guard-readonly-*/workspace")
_GO_ON = "go on"
_POLL_SECONDS = 0.05
_JOIN_SECONDS = 30
# Says where it waits, so that a case never takes another one's file for its own. When it gives up it
# takes that back: a box may hand its files over only then, and a fault that late is no fault at all.
GIVE_UP_TEXT = f"""pathlib.Path("{READY_FILE}").write_text("gave up", encoding="utf-8")"""
WAIT_TEXT = f"""pathlib.Path("{READY_FILE}").write_text(str(pathlib.Path.cwd()), encoding="utf-8")
deadline = time.monotonic() + {PAUSE_LIMIT_SECONDS}
while pathlib.Path("{CONTINUE_FILE}").read_text(encoding="utf-8") != "{_GO_ON}":
"""
PAUSE_TEXT = f"""import pathlib
import sys
import time

{WAIT_TEXT}    if time.monotonic() > deadline:
        {GIVE_UP_TEXT}
        print("nobody answered")
        sys.exit(1)
    time.sleep(0.05)
print("went on")
"""

Fault = Callable[[], dict[str, Any]]


def said_by_script(workspace: Path, relative: str) -> Path | None:
    """The folder whose files this workspace's script reads, once the script wrote ``relative``.

    The Linux box shows the workspace itself and keeps the script's writes in a layer. The Windows
    box runs the script in a copy, and a change to the workspace never reaches that copy.
    """
    for place in (workspace / relative, *BOX_LAYERS.glob(f"{_BOX_LAYER_FILES}/{relative}")):
        try:
            if place.read_text(encoding="utf-8") == str(workspace.resolve()):
                return workspace
        except (OSError, ValueError):
            # Not written yet, or the box has just been removed.
            continue
    copies = workspace.parent / BOX_COPIES
    for copy in (found for name in _BOX_COPY_FILES for found in copies.glob(name)):
        try:
            # Compared as folders: Windows may spell one folder in more than one way.
            if Path((copy / relative).read_text(encoding="utf-8")).samefile(copy):
                return copy
        except (OSError, ValueError):
            continue
    return None


class PausedFault:
    """Wait for the session's pause, run ``fault`` once, then let the session go on."""

    def __init__(self, workspace: Path, report: Path, fault: Fault, finish: Fault | None = None):
        """Hold the pause files, the report's path, the fault and an optional reading after the session."""
        self._workspace = workspace
        self._report = report
        self._fault = fault
        self._finish = finish
        self._stop = threading.Event()
        self._result: dict[str, Any] = {"applied": False}
        self._thread = threading.Thread(target=self._run, name="piece-fault", daemon=True)

    def __enter__(self) -> PausedFault:
        # A name nobody made: created, never followed.
        self._write_continue(self._workspace, "", os.O_EXCL)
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

    def _write_continue(self, folder: Path, text: str, extra: int = 0) -> None:
        """Write in place: a file put in this one's place would not reach a running box."""
        flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | extra
        with os.fdopen(os.open(folder / CONTINUE_FILE, flags, 0o600), "w", encoding="utf-8") as file:
            file.write(text)

    def _attempt(self, step: Fault) -> None:
        try:
            self._result.update(step())
        except Exception as error:
            # The name only: a message may hold a path.
            self._result.update(applied=False, error=type(error).__name__)

    def _run(self) -> None:
        while (folder := said_by_script(self._workspace, READY_FILE)) is None:
            if self._stop.is_set():
                return
            time.sleep(_POLL_SECONDS)
        try:
            self._attempt(lambda: {"applied": True, **self._fault()})
        finally:
            self._write_continue(folder, _GO_ON)


def read_report(path: Path) -> dict[str, Any]:
    """What the lane recorded, or an empty report when there is none."""
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return report if isinstance(report, dict) else {}
