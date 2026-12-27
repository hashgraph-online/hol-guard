"""Create a symbolic link, or skip where a developer's Windows account may not."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

_PRIVILEGE_NOT_HELD = 1314


def symlink_or_skip(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target)
    except OSError as error:
        # CI accounts may create links, so there this stays a failure and the check cannot vanish.
        if getattr(error, "winerror", None) != _PRIVILEGE_NOT_HELD or os.environ.get("CI"):
            raise
        pytest.skip("this Windows account may not create symbolic links")
