"""Fixture roots that cannot outlive the test run that made them.

The replay gates create a private fixture home on macOS and start native
runtimes there: a daemon, residents and resident clients whose guard home sits
inside the root. The fixture stops them in its ``finally``, but a run that is
killed (a cancelled job, a closed terminal, a timeout) never gets there, and
its runtimes keep running against a home nobody uses. Left alone they keep
reading secure state, and on a developer Mac with a locked keychain those reads
queued password dialogs until securityd stalled for every process.

Each root therefore records the pid and start time of the run that owns it. Before a run makes
its own root it reaps every root of the same kind whose owner is gone: it kills
the processes that still name that root on their command line, then removes it.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

OWNER_FILE = ".fixture-owner-pid"
# A root without an owner record comes from a run before this helper; treat it
# as abandoned only once no run could plausibly still be using it.
UNOWNED_STALE_SECONDS = 6 * 60 * 60


def claim_fixture_root(prefix: str, parent: str | None = None) -> Path:
    """A new fixture root under ``parent``, after reaping abandoned ones."""
    if parent is None:
        # PATH tools need trusted ancestors, and the simulated home must not
        # inherit the checkout's Git root or its workspace permissions.
        home = Path.home()
        base = home / "guard-gate-fixtures"
        for directory, forbidden in ((home, 0o022), (base, 0o077)):
            if directory == base:
                base.mkdir(mode=0o700, exist_ok=True)
            info = directory.lstat()
            if directory.is_symlink() or info.st_uid != os.getuid() or info.st_mode & forbidden:
                raise PermissionError("Gate fixtures need a private directory")
        parent = str(base)
    reap_abandoned_roots(prefix, parent)
    root = Path(tempfile.mkdtemp(prefix=prefix, dir=parent)).resolve()
    (root / OWNER_FILE).write_text(owner_record(os.getpid()), encoding="utf-8")
    return root


def owner_record(pid: int) -> str:
    """``<pid> <start time>``: the start time tells a reused pid from the owner."""
    return f"{pid} {_start_time(pid)}"


def reap_abandoned_roots(prefix: str, parent: str) -> list[Path]:
    reaped: list[Path] = []
    for root in sorted(Path(parent).glob(f"{prefix}*")):
        if root.is_symlink() or not root.is_dir() or not _abandoned(root):
            continue
        stop_processes_naming(root)
        shutil.rmtree(root, ignore_errors=True)
        reaped.append(root)
    return reaped


def stop_processes_naming(root: Path) -> list[int]:
    """SIGKILL this user's processes whose command line names ``root``."""
    spellings = {str(root), str(root.resolve())}
    for spelling in list(spellings):
        if spelling.startswith("/private/"):
            spellings.add(spelling[len("/private") :])
        else:
            spellings.add("/private" + spelling)
    listing = subprocess.run(
        ["/bin/ps", "-axww", "-o", "pid=,uid=,command="],
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    stopped: list[int] = []
    for line in listing.splitlines():
        fields = line.split(None, 2)
        if len(fields) < 3 or not fields[0].isdigit() or not fields[1].isdigit():
            continue
        pid, uid, command = int(fields[0]), int(fields[1]), fields[2]
        if pid == os.getpid() or uid != os.getuid():
            continue
        if not any(_names_root(command, spelling) for spelling in spellings):
            continue
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            continue
        stopped.append(pid)
    return stopped


def _names_root(command: str, root: str) -> bool:
    start = command.find(root)
    while start >= 0:
        end = start + len(root)
        if end == len(command) or command[end] in "/ \"'":
            return True
        start = command.find(root, start + 1)
    return False


def _abandoned(root: Path) -> bool:
    try:
        record = (root / OWNER_FILE).read_text(encoding="utf-8").split(None, 1)
    except FileNotFoundError:
        try:
            return time.time() - root.stat().st_mtime > UNOWNED_STALE_SECONDS
        except OSError:
            return False
    except OSError:
        return False
    if not record or not record[0].isdigit():
        return False
    owner = int(record[0])
    started = record[1].strip() if len(record) > 1 else ""
    if not _alive(owner):
        return True
    # A live process under the owner's pid is the owner only if it started
    # when the owner did; otherwise the pid was reused after the run died.
    # An unreadable start time keeps the root rather than risk a live run's.
    current = _start_time(owner)
    return bool(started) and bool(current) and current != started


def _start_time(pid: int) -> str:
    return subprocess.run(
        ["/bin/ps", "-o", "lstart=", "-p", str(pid)],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()


def _alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True
