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


def native_runtime_hostless() -> bool:
    """Refuse compatibility for unreadable, rejected or incomplete installations.

    Do not run or validate a candidate here. A rejected executable, dangling
    link, orphaned manifest or unreadable path is evidence against absence.
    """
    from .native_runtime import (
        _bundled_runtime_candidate,
        _runtime_candidates,
        native_mode,
    )

    try:
        if native_mode() != "auto":
            return False
        bundled = _bundled_runtime_candidate()
        paths = _runtime_candidates()
        if not paths or bundled not in paths:
            return False
        try:
            parent = bundled.parent.lstat()
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISDIR(parent.st_mode) or getattr(parent, "st_file_attributes", 0) & getattr(
                stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0
            ):
                return False
        return all(_missing(path) for path in (*paths, bundled.with_name("runtime-manifest.json")))
    except (OSError, RuntimeError, ValueError):
        return False
