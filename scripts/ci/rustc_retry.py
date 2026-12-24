#!/usr/bin/env python3
"""Run rustc and keep it from deleting its own open incremental session.

After loading saved state, rustc removes sessions that nobody holds and that are
older than ten seconds. On macOS its lock does not hold against itself, so a
large crate on a slow machine can remove the session it has just opened. Cargo
would fail the whole build for that, minutes later.

Before it removes a session, rustc opens the lock file of that session to write.
So Cargo calls rustc through this program, which makes the file read-only as soon
as rustc has it open. When rustc ends, the file becomes writable again, because
the next build has to open it the same way to reuse the session. If a session is
lost anyway, only that crate is repeated.
"""

from __future__ import annotations

import contextlib
import subprocess
import sys
import threading
from collections.abc import Sequence
from pathlib import Path

LOST_SESSION = b"failed to create dependency graph"
TRIES = 5
INCREMENTAL = "incremental="
READ_ONLY = 0o400
WRITABLE = 0o600
LOOK_EVERY_SECONDS = 0.25


def session_locks(command: Sequence[str]) -> set[Path]:
    """List the session lock files of the crate that this command compiles."""
    state = next((word.partition(INCREMENTAL)[2] for word in command if INCREMENTAL in word), "")
    if not state or "--crate-name" not in command[:-1]:
        return set()
    crate = command[command.index("--crate-name") + 1]
    return set(Path(state).glob(f"{crate}-*/s-*.lock"))


def set_mode(locks: set[Path], mode: int) -> None:
    for lock in locks:
        with contextlib.suppress(FileNotFoundError):
            lock.chmod(mode)


def protect_new_sessions(command: Sequence[str], known: set[Path], ended: threading.Event) -> None:
    """Keep each lock file that appears read-only until rustc ends; rustc keeps the file it has open.

    A crate and its tests share a name and compile at the same time. The one that
    ends first makes both files writable, so the other one protects its own again.
    """
    try:
        while not ended.wait(LOOK_EVERY_SECONDS):
            set_mode(session_locks(command) - known, READ_ONLY)
    finally:
        set_mode(session_locks(command) - known, WRITABLE)


def compile_once(command: Sequence[str]) -> tuple[int, list[bytes]]:
    """Run rustc and pass its messages on, but hold back a report of a lost session."""
    held: list[bytes] = []
    ended = threading.Event()
    guard = threading.Thread(target=protect_new_sessions, args=(command, session_locks(command), ended))
    # Cargo hands out its job slots through open files that rustc has to inherit.
    process = subprocess.Popen(command, stderr=subprocess.PIPE, close_fds=False)
    assert process.stderr is not None
    guard.start()
    try:
        for line in process.stderr:
            if held or LOST_SESSION in line:
                held.append(line)
                continue
            # Cargo starts dependent crates as soon as it reads of finished metadata.
            sys.stderr.buffer.write(line)
            sys.stderr.buffer.flush()
        code = process.wait()
    finally:
        ended.set()
        guard.join()
    return (code if code >= 0 else 128 - code), held


def main(command: Sequence[str]) -> int:
    code, held = compile_once(command)
    for _ in range(TRIES - 1):
        if code == 0 or not held:
            break
        code, held = compile_once(command)
    sys.stderr.buffer.write(b"".join(held))
    sys.stderr.buffer.flush()
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
