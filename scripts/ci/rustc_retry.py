#!/usr/bin/env python3
"""Run rustc, again if it deleted its own open incremental session.

After loading saved state, rustc removes sessions that nobody holds and that are
older than ten seconds. On macOS its lock does not hold against itself, so a
large crate on a slow machine can remove the session it has just opened. It then
stops before it compiles anything. Cargo would fail the whole build for that, so
Cargo calls rustc through this program, which repeats only the affected crate.
"""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Sequence

LOST_SESSION = b"failed to create dependency graph"
TRIES = 5


def compile_once(command: Sequence[str]) -> tuple[int, list[bytes]]:
    """Run rustc and pass its messages on, but hold back a report of a lost session."""
    held: list[bytes] = []
    # Cargo hands out its job slots through open files that rustc has to inherit.
    process = subprocess.Popen(command, stderr=subprocess.PIPE, close_fds=False)
    assert process.stderr is not None
    for line in process.stderr:
        if held or LOST_SESSION in line:
            held.append(line)
            continue
        # Cargo starts dependent crates as soon as it reads of finished metadata.
        sys.stderr.buffer.write(line)
        sys.stderr.buffer.flush()
    code = process.wait()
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
