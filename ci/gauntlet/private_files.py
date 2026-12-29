"""Create the owner-only files a case stages, on every platform the lane runs on."""

from __future__ import annotations

import os
from pathlib import Path


def new_private_file(path: Path) -> int:
    """Create ``path`` for the owner only and return its descriptor.

    The call fails when anything is already there. ``O_EXCL`` alone refuses a link on every
    platform; Windows has no ``O_NOFOLLOW`` to say it twice. It does have a text mode that
    changes line endings, which ``O_BINARY`` turns off.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    return os.open(path, flags, 0o600)
