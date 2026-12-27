"""Cross-process Guard storage access gate, re-entrant per thread and home.

The gate is a lock on ``<guard home>/storage-access.lock``: ``flock`` on
POSIX and a whole-file ``LockFileEx`` on Windows, the same lock the Rust
resident takes. Shared holds coexist on both platforms, Python's and Rust's
alike, and an exclusive hold excludes every other. Windows ``msvcrt.locking``
cannot express a shared hold (``LK_NBRLCK`` is exclusive), and using it let a
draining resident writer, whose overlapping shared holds never leave a gap,
starve every Python reader for the whole connect timeout.

A thread that already holds the gate for a home nests every further hold for
that same home, whichever ``GuardStore`` instance asks: a nested store (for
example the one that provisions the resident verifier key inside a native
store call) must not wait on its own thread's hold, because an exclusive
hold on another descriptor would. Holds from other threads and processes
still contend on the file lock.
"""

from __future__ import annotations

import errno
import os
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import IO

from .sqlite_tuning import sqlite_connect_timeout_seconds

_LOCK_FILE_NAME = "storage-access.lock"
_QUARANTINE_PENDING_FILE = "guard.db.quarantine-pending"
_LOCAL = threading.local()


class StorageQuarantinePendingError(BlockingIOError):
    """An interrupted native recovery is fencing ordinary store access."""


class _Hold:
    __slots__ = ("depth", "exclusive")

    def __init__(self, *, exclusive: bool) -> None:
        self.depth = 1
        self.exclusive = exclusive


def _holds() -> dict[str, _Hold]:
    holds = getattr(_LOCAL, "holds", None)
    if holds is None:
        holds = {}
        _LOCAL.holds = holds
    return holds


def _gate_key(lock_path: Path) -> str:
    return os.path.normcase(os.path.abspath(lock_path))


def _require_complete_quarantine(guard_home: Path) -> None:
    try:
        (guard_home / _QUARANTINE_PENDING_FILE).lstat()
    except FileNotFoundError:
        return
    raise StorageQuarantinePendingError("Guard storage quarantine is pending.")


def _is_definite_lock_contention(error: OSError, *, windows: bool) -> bool:
    # Windows LockFileEx exposes ERROR_LOCK_VIOLATION. POSIX flock reports
    # EWOULDBLOCK/EAGAIN. Permission or unrelated I/O errors are not contention.
    if windows:
        return getattr(error, "winerror", None) == 33
    return error.errno in {errno.EAGAIN, errno.EWOULDBLOCK}


def _lock(handle: IO[bytes], *, exclusive: bool) -> None:
    """Take the gate without blocking; raises ``OSError`` when it is held."""

    if os.name == "nt":
        from .native_command_control_windows_lock import try_lock_whole_file

        try_lock_whole_file(handle.fileno(), shared=not exclusive)
    else:
        import fcntl

        mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        fcntl.flock(handle.fileno(), mode | fcntl.LOCK_NB)


def _unlock(handle: IO[bytes]) -> None:
    if os.name == "nt":
        from .native_command_control_windows_lock import unlock_whole_file

        unlock_whole_file(handle.fileno())
    else:
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


@contextmanager
def _nested(hold: _Hold) -> Iterator[None]:
    hold.depth += 1
    try:
        yield
    finally:
        hold.depth -= 1


@contextmanager
def _owned(key: str, *, exclusive: bool) -> Iterator[None]:
    holds = _holds()
    holds[key] = _Hold(exclusive=exclusive)
    try:
        yield
    finally:
        holds.pop(key, None)


@contextmanager
def hold_storage_gate(guard_home: Path, *, exclusive: bool) -> Iterator[None]:
    """Hold the gate until the block exits, waiting up to the connect timeout."""

    lock_path = guard_home / _LOCK_FILE_NAME
    key = _gate_key(lock_path)
    hold = _holds().get(key)
    if hold is not None and hold.depth > 0:
        if exclusive and not hold.exclusive:
            raise RuntimeError("Cannot upgrade an active Guard storage read gate.")
        with _nested(hold):
            yield
        return
    deadline = time.monotonic() + sqlite_connect_timeout_seconds()
    with lock_path.open("a+b") as handle:
        while True:
            try:
                _lock(handle, exclusive=exclusive)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Timed out waiting for Guard storage access.") from None
                time.sleep(0.01)
        try:
            _require_complete_quarantine(guard_home)
            with _owned(key, exclusive=exclusive):
                yield
        finally:
            _unlock(handle)


@contextmanager
def try_hold_storage_gate(guard_home: Path, *, exclusive: bool, strict_contention: bool = False) -> Iterator[bool]:
    """Attempt the gate once without blocking; yields whether it is held.

    Nesting under this thread's hold for the same home yields True, while
    upgrading a shared hold to exclusive yields False instead of raising.
    Strict contention mode propagates open, quarantine and non-lock errors.
    """

    lock_path = guard_home / _LOCK_FILE_NAME
    key = _gate_key(lock_path)
    hold = _holds().get(key)
    if hold is not None and hold.depth > 0:
        if exclusive and not hold.exclusive:
            yield False
            return
        with _nested(hold):
            yield True
        return
    handle: IO[bytes] | None = None
    try:
        acquired = False
        try:
            handle = lock_path.open("a+b")
        except OSError:
            if strict_contention:
                raise
        else:
            try:
                _lock(handle, exclusive=exclusive)
                acquired = True
            except OSError as error:
                if strict_contention and not _is_definite_lock_contention(error, windows=os.name == "nt"):
                    raise
        if not acquired or handle is None:
            yield False
            return
        try:
            try:
                _require_complete_quarantine(guard_home)
            except OSError:
                if strict_contention:
                    raise
                yield False
                return
            with _owned(key, exclusive=exclusive):
                yield True
        finally:
            _unlock(handle)
    finally:
        if handle is not None:
            handle.close()
