"""Find, hold, resume and end processes the same way on every platform the lane runs on.

POSIX has signals, ``pgrep`` and ``ps`` for this. Windows has none of them, and ``os.kill`` with any
number there ends the process, so asking "is it alive" that way would kill it. ``windows_processes``
answers the same questions through the system's own calls and is loaded only there.
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
from contextlib import suppress

WINDOWS = os.name == "nt"
# Windows has no such signals; there the numbers only name what to do.
HOLD = getattr(signal, "SIGSTOP", -1)
GO_ON = getattr(signal, "SIGCONT", -2)
END = getattr(signal, "SIGKILL", -3)


def send(pid: int, number: int) -> None:
    """Hold, resume or end one process. One that is gone or not ours is left alone."""
    if WINDOWS:
        from . import windows_processes

        {HOLD: windows_processes.hold, GO_ON: windows_processes.go_on, END: windows_processes.end}[number](pid)
        return
    with suppress(ProcessLookupError, PermissionError):
        os.kill(pid, number)


def exists(pid: int) -> bool:
    """Whether the process is still there, without touching it."""
    if WINDOWS:
        from . import windows_processes

        return windows_processes.exists(pid)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def naming(pattern: str, folder: str, after: str, *, timeout: float | None = None) -> set[int] | None:
    """The processes whose command line has ``pattern``, then ``folder``, then one of the characters ``after``.

    ``None`` when they could not be listed. No command line is read back or kept in the evidence.
    """
    if WINDOWS:
        from . import windows_processes

        return windows_processes.naming(pattern, folder, after)
    expression = f"{pattern}{re.escape(folder)}[{after}]"
    try:
        found = subprocess.run(
            ["pgrep", "-f", "--", expression], capture_output=True, text=True, check=False, timeout=timeout
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    # 1 means that nothing matched; anything higher is a failed look.
    return {int(line) for line in found.stdout.split()} if found.returncode in {0, 1} else None


def parents(pids: list[int]) -> dict[int, int]:
    """The parent of each of these processes that is still there."""
    if WINDOWS:
        from . import windows_processes

        table = windows_processes.table()
        return {pid: table[pid] for pid in pids if pid in table}
    listed = subprocess.run(
        ["ps", "-o", "pid=,ppid=", "-p", ",".join(map(str, pids)) or "0"],
        capture_output=True,
        text=True,
        check=False,
    )
    return dict(map(int, line.split()) for line in listed.stdout.splitlines() if len(line.split()) == 2)


def going(pids: set[int], *, timeout: float | None = None) -> set[int] | None:
    """Those of these processes that are still there and not held, or ``None`` when that could not be seen."""
    if WINDOWS:
        from . import windows_processes

        return windows_processes.going(pids)
    try:
        listed = subprocess.run(
            ["ps", "-o", "pid=,stat=", "-p", ",".join(map(str, sorted(pids))) or "0"],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    rows = [line.split() for line in listed.stdout.splitlines()]
    # 1 means that they have all ended since; anything higher, or a row nobody can read, is a failed look.
    if listed.returncode not in {0, 1} or any(len(row) != 2 for row in rows):
        return None
    return {int(pid) for pid, state in rows if not state.startswith("T")}
