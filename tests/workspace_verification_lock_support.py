"""Cross-process interop for the optional schema lock and the existing legacy lease."""

from __future__ import annotations

import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from codex_plugin_scanner.guard.advisory_lock_handoff import hold_advisory_file_lock

_HOLDER = """
import sys
import time
from pathlib import Path
from codex_plugin_scanner.guard.advisory_lock_handoff import hold_advisory_file_lock
path, ready, release = map(Path, sys.argv[1:])
with hold_advisory_file_lock(path=path, timeout_seconds=5, poll_seconds=0.01, timeout_message="fixture"):
    ready.touch()
    deadline = time.monotonic() + 15
    while not release.exists():
        if time.monotonic() >= deadline:
            raise SystemExit(3)
        time.sleep(0.01)
"""

_ATTEMPT = """
import sys
from pathlib import Path
from codex_plugin_scanner.guard.advisory_lock_handoff import hold_advisory_file_lock
try:
    with hold_advisory_file_lock(path=Path(sys.argv[1]), timeout_seconds=0, poll_seconds=0, timeout_message="fixture"):
        pass
except TimeoutError:
    raise SystemExit(2)
"""


@contextmanager
def external_legacy_schema_lock(path: Path) -> Iterator[None]:
    """Hold the legacy lease in another process; the in-process lock cannot mask OS interop."""
    ready, release = path.with_suffix(".test-ready"), path.with_suffix(".test-release")
    assert not ready.exists() and not release.exists()
    with subprocess.Popen(
        [sys.executable, "-I", "-c", _HOLDER, str(path), str(ready), str(release)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as child:
        try:
            deadline = time.monotonic() + 10
            while not ready.exists():
                assert child.poll() is None and time.monotonic() < deadline, "legacy fixture could not take lock"
                time.sleep(0.01)
            yield
        finally:
            release.touch()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
            assert child.returncode == 0, "legacy fixture did not release lock"


def _legacy_attempt(path: Path) -> int:
    return subprocess.run(
        [sys.executable, "-I", "-c", _ATTEMPT, str(path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=10,
    ).returncode


def assert_legacy_lock_interop(path: Path) -> None:
    """The strict lease excludes the legacy process and releases the same range."""
    with hold_advisory_file_lock(
        path=path, timeout_seconds=0, poll_seconds=0, timeout_message="fixture", strict_contention=True
    ):
        assert _legacy_attempt(path) == 2
    assert _legacy_attempt(path) == 0
