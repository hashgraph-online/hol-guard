"""The live processes of this computer: id, parent and command line, on Linux, macOS and Windows.

Linux reads ``/proc``. macOS asks ``ps``; Windows asks its own process list through PowerShell.
Command lines may carry paths or tokens: callers match on them and never print them.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

_LIST_SECONDS = 60
_WINDOWS_LIST = (
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
    "Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, CommandLine | ConvertTo-Json -Compress"
)


@dataclass(frozen=True)
class Process:
    pid: int
    parent: int
    command: str
    # The exact arguments where the system tells them apart (Linux). ``command`` joins them with spaces.
    argv: tuple[str, ...] = ()


def alive_pids() -> set[int]:
    if sys.platform.startswith("linux"):
        return {int(entry) for entry in os.listdir("/proc") if entry.isdigit()}
    return set(processes())


def processes() -> dict[int, Process]:
    """Every live process by id. One that ends while the list is read is left out."""

    if sys.platform.startswith("linux"):
        found = (_from_proc(pid) for pid in alive_pids())
        return {process.pid: process for process in found if process is not None}
    if sys.platform == "win32":
        return from_windows(_run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_LIST]))
    return from_ps(_run(["ps", "-axww", "-o", "pid=,ppid=,command="]))


def _run(argv: list[str]) -> str:
    # A list that could not be read must fail the check. An empty one would look like a clean stop.
    ran = subprocess.run(argv, capture_output=True, timeout=_LIST_SECONDS, check=True)
    return ran.stdout.decode("utf-8", errors="replace")


def _from_proc(pid: int) -> Process | None:
    try:
        parent = int(Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rsplit(")", 1)[1].split()[1])
        command = Path(f"/proc/{pid}/cmdline").read_bytes().decode("utf-8", errors="replace")
    except (OSError, ValueError, IndexError):
        return None
    return Process(pid, parent, command.replace("\0", " ").strip(), tuple(command.rstrip("\0").split("\0")))


def from_ps(listed: str) -> dict[int, Process]:
    found: dict[int, Process] = {}
    for line in listed.splitlines():
        parts = line.split(None, 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            pid = int(parts[0])
            found[pid] = Process(pid, int(parts[1]), parts[2] if len(parts) == 3 else "")
    return found


def from_windows(listed: str) -> dict[int, Process]:
    # PowerShell writes one object, not a list, when there is only one.
    rows = json.loads(listed)
    found = {}
    for row in rows if isinstance(rows, list) else [rows]:
        pid = int(row["ProcessId"])
        found[pid] = Process(pid, int(row["ParentProcessId"]), row["CommandLine"] or "")
    return found


def ancestors(listed: dict[int, Process], pid: int) -> set[int]:
    """``pid`` and every process above it, so that a check never stops its own runner."""

    chain: set[int] = set()
    while pid > 1 and pid not in chain:
        chain.add(pid)
        above = listed.get(pid)
        if above is None:
            break
        pid = above.parent
    return chain


def end(pid: int, *, force: bool = False) -> None:
    """Ask a process to end. Windows has no request: it ends the process at once."""

    hard = getattr(signal, "SIGKILL", signal.SIGTERM)
    try:
        os.kill(pid, hard if force else signal.SIGTERM)
    except OSError:
        return
