"""Default qualification roots and the private-directory rules for them.

The driver owns three roots: the shared cache, the parent folder of case
fixtures (each case's HOME and projects) and a per-user temporary root for run
evidence. Only these are ever tightened to mode 0o700; any other folder is
verified and refused if other users can enter it.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

from .fixtures import mkdir_private

DEFAULT_CACHE_ROOT = Path.home() / ".cache" / "hol-guard-gauntlet"
# Case fixtures, and so each case's HOME and project folders, are built here.
# Keep the name short and plain: the agent copies these paths into commands, and
# Luna repeatedly misspelled the earlier `hol-guard-gauntlet-work` (`hol-guardlet`,
# `hol-guard-ganlet`), running an unlisted command and leaving the case not exercised.
DEFAULT_WORK_PARENT = Path.home() / "gw"


def default_tmp_root() -> Path:
    """The per-user private temporary root; POSIX only (``os.getuid``)."""
    return Path("/tmp") / f"hol-guard-gauntlet-{os.getuid()}"


def default_work_parent(cache_root: Path) -> Path:
    """Where case fixtures, and so each case's HOME, are built by default.

    A real user's home has no world-writable ancestor, and Guard's sealed
    ancestry checks depend on that: a launcher under ``~/.local/bin`` is only
    an execution root when every folder above it is closed to other users. A
    work parent under the sticky, world-writable ``/tmp`` would deny every
    home launcher.

    Nor do real projects sit below a hidden folder, and Guard reads paths
    there more carefully: a search inside a checkout under ``~/.cache`` asks
    for review where the same search in ``~/projects`` does not. So the
    default is a plain folder in the operator's home, and an explicit
    ``--cache-root`` keeps its fixtures beside its caches. Both sides are
    resolved, so a home reached through a symlink still gets the default.
    """
    if cache_root.resolve() == DEFAULT_CACHE_ROOT.resolve():
        return DEFAULT_WORK_PARENT
    return cache_root / "w"


def hidden_component(path: Path) -> str | None:
    """The first hidden folder name in ``path``, if any."""
    return next((part for part in path.parts if part.startswith(".") and part not in (".", "..")), None)


def driver_owned(path: Path) -> bool:
    """Whether path sits inside one of the driver's own default roots."""
    resolved = path.resolve()
    defaults = (DEFAULT_CACHE_ROOT.resolve(), DEFAULT_WORK_PARENT.resolve(), default_tmp_root().resolve())
    return any(resolved.is_relative_to(root) for root in defaults)


def private_dir(path: Path, *, tighten: bool = False) -> Path:
    """Create or verify a directory only this user can enter.

    Missing components are created with mode 0o700. An existing directory with
    group or other permissions is only tightened when ``tighten`` is set (the
    driver's own default roots); every other location is verified, never
    modified, and rejected outright.
    """
    mkdir_private(path)
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode):
        raise RuntimeError("not a real directory: " + str(path))
    if info.st_uid != os.getuid():
        raise RuntimeError("not owned by this user: " + str(path))
    if info.st_mode & 0o077:
        if tighten:
            # An older version left group/other bits on this user's own roots.
            with suppress(OSError):
                os.chmod(path, 0o700)
        if os.lstat(path).st_mode & 0o077:
            raise RuntimeError("directory is not private to this user: " + str(path))
    return path


@contextmanager
def file_lock(path: Path) -> Iterator[None]:
    """Serialize cache writers across driver processes; POSIX flock only."""
    import fcntl

    private_dir(path.parent, tighten=driver_owned(path.parent))
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def work_parent(explicit: Path | None, cache_root: Path) -> Path:
    """The resolved work parent, refused when it sits below a hidden folder.

    Every case's project would then live where no real checkout does, and
    Guard reviews reads there that it allows in an ordinary project: the run
    would report false positives the release does not have.
    """
    parent = (explicit or default_work_parent(cache_root)).resolve()
    hidden = hidden_component(parent)
    if hidden is not None:
        raise ValueError(f"work parent must not be inside a hidden folder ({hidden}): {parent}")
    return parent
