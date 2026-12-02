"""Keep a Gauntlet run's disk use small: clone host binaries and slim finished case roots.

A case root holds a 250 MB copy of the native runtime the Guard daemon places in its
Guard home, the compiled command packs (13 MB), the model catalog database the agent
writes (9 MB) and any Node or Bun binaries a fixture plants in its home (120 MB each).
Nothing reads them once the case has written its evidence, yet a run left tens of
gigabytes behind on a host with a fixed disk. A pass keeps only the small logs, and a
failure keeps the logs, the Guard database and the workspace so it can be diagnosed.
"""

from __future__ import annotations

import ctypes
import os
import shutil
import stat
import sys
from contextlib import suppress
from pathlib import Path

KEEP_ENV = "HOL_GUARD_GAUNTLET_KEEP_CASE_DIRS"
# A file this large inside a kept failure root is a copied runtime or a downloaded library.
OVERSIZE_BYTES = 8 * 1024 * 1024
_AGENT_STATE = ("models.db", "models.db-shm", "models.db-wal", "agent.db", "agent.db-shm", "agent.db-wal")
_LOG_SUFFIXES = (".jsonl", ".txt", ".json", ".log")


def _clonefile(source: Path, target: Path) -> bool:
    """Make ``target`` a copy-on-write clone of ``source`` on APFS; False when that is not possible."""
    if sys.platform != "darwin":
        return False
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.clonefile(os.fsencode(source), os.fsencode(target), 0) == 0
    except (OSError, AttributeError):
        return False


def copy_file(source: str | os.PathLike[str], target: str | os.PathLike[str]) -> str:
    """Copy a file with its metadata, sharing the disk blocks when the volume can.

    A clone is an independent file: a write to either one copies the blocks it
    touches, so a fixture still cannot reach the host's binary through its copy,
    which is why the fixtures copy rather than link. Without clone support this
    is an ordinary full copy.
    """
    source_path, target_path = Path(source), Path(target)
    if not os.path.lexists(target_path) and not source_path.is_symlink() and _clonefile(source_path, target_path):
        return str(target)
    return shutil.copy2(source, target)


def _remove(path: Path) -> None:
    """Remove one entry without following a link, so a case cannot aim this at the host."""
    try:
        info = path.lstat()
    except OSError:
        return
    if stat.S_ISDIR(info.st_mode):
        shutil.rmtree(path, ignore_errors=True)
    else:
        with suppress(OSError):
            path.unlink()


def _remove_oversize(root: Path) -> None:
    for directory, names, files in os.walk(root, followlinks=False):
        names[:] = [name for name in names if not (Path(directory) / name).is_symlink()]
        for name in files:
            path = Path(directory) / name
            try:
                info = path.lstat()
            except OSError:
                continue
            if stat.S_ISREG(info.st_mode) and info.st_size >= OVERSIZE_BYTES:
                _remove(path)


def slim_case_root(root: Path, *, passed: bool) -> None:
    """Drop what a finished case no longer needs; the small evidence stays.

    Call this only after the case's daemon and resident have been stopped and
    its own checks have read the disk. ``passed`` False keeps the workspace, the
    Guard database and the logs for diagnosis and removes only the heavy files.
    """
    if os.environ.get(KEEP_ENV) or not root.is_dir() or root.is_symlink():
        return
    private = root / "private-evidence"
    _remove(root / "guard-home" / "native-exec")
    _remove(root / "guard-home" / "native-runtime" / "command-packs")
    _remove(private / "agent")
    if passed:
        for name in ("home", "guard-home", "bin"):
            _remove(root / name)
        for entry in private.iterdir() if private.is_dir() else ():
            if entry.is_dir() or not entry.name.endswith(_LOG_SUFFIXES):
                _remove(entry)
        return
    for name in ("home", "guard-home"):
        _remove_oversize(root / name)
