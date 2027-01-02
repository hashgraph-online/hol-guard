"""Positive evidence for scanner-only compatibility when no native runtime is installed."""

from __future__ import annotations

import stat
from pathlib import Path


def _missing(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    except (OSError, RuntimeError, ValueError):
        return False
    return False


def native_bundled_runtime_absent() -> bool:
    """Positively establish absence of both installed wheel artifacts."""
    from .native_runtime import _bundled_runtime_candidate

    try:
        bundled = _bundled_runtime_candidate()
        try:
            parent = bundled.parent.lstat()
        except FileNotFoundError:
            parent = None
        else:
            if not stat.S_ISDIR(parent.st_mode) or getattr(parent, "st_file_attributes", 0) & getattr(
                stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0
            ):
                return False
        if not all(_missing(path) for path in (bundled, bundled.with_name("runtime-manifest.json"))):
            return False
        try:
            after = bundled.parent.lstat()
        except FileNotFoundError:
            return parent is None
        return parent is not None and (parent.st_dev, parent.st_ino, parent.st_mode) == (
            after.st_dev,
            after.st_ino,
            after.st_mode,
        )
    except (OSError, RuntimeError, ValueError):
        return False


def native_runtime_hostless() -> bool:
    """Refuse compatibility for unreadable, rejected or incomplete installations.

    Do not run or validate a candidate here. A rejected executable, dangling
    link, orphaned manifest or unreadable path is evidence against absence.
    """
    from .native_runtime import native_mode

    return native_mode() == "auto" and native_runtime_all_candidates_absent()


def native_runtime_all_candidates_absent() -> bool:
    """Prove candidate absence without treating force mode as hostless."""
    from .native_runtime import _bundled_runtime_candidate, _runtime_candidates

    try:
        bundled = _bundled_runtime_candidate()
        paths = _runtime_candidates()
        if not paths or bundled not in paths:
            return False
        return native_bundled_runtime_absent() and all(_missing(path) for path in paths)
    except (OSError, RuntimeError, ValueError):
        return False
