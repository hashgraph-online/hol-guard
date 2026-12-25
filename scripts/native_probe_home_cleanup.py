"""Delete a probe's temporary folder once a stopped daemon has let go of it."""

from __future__ import annotations

import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

HOME_RELEASE_TIMEOUT_SECONDS = 10.0


def clean_up_released_folder(
    folder: tempfile.TemporaryDirectory[str], *, timeout_seconds: float = HOME_RELEASE_TIMEOUT_SECONDS
) -> None:
    """Clean up ``folder``, waiting for the daemon's last helper to close its files.

    Windows refuses to delete a file another process has open, and a helper the
    daemon started can close the database just after the daemon has exited. A
    file still held at the deadline is a leaked process, so the error stands.
    """

    deadline = time.monotonic() + timeout_seconds
    while True:
        try:
            folder.cleanup()
            return
        except PermissionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.1)


@contextmanager
def released_folder(*, prefix: str, parent: Path | str | None) -> Iterator[str]:
    """A temporary folder for a probe that stops its daemon before it leaves.

    A probe that failed keeps its own error: a file its daemon still holds must
    not replace the reason the probe stopped.
    """

    folder = tempfile.TemporaryDirectory(prefix=prefix, dir=parent)
    try:
        yield folder.name
    except BaseException:
        with suppress(OSError):
            folder.cleanup()
        raise
    clean_up_released_folder(folder)


__all__ = ["HOME_RELEASE_TIMEOUT_SECONDS", "clean_up_released_folder", "released_folder"]
