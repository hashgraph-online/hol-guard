"""Path classification for MCP development files."""

from __future__ import annotations

import re
from pathlib import Path

TEST_FILE_RE = re.compile(r"(?:^test_|\.test\.[^.]+$|\.spec\.[^.]+$|_test\.[^.]+$)", re.I)
_TEST_PATH_PARTS = frozenset({"tests", "test", "__tests__", "fixtures", "fixture"})


def is_test_surface(relative_path: Path) -> bool:
    """Return whether a path is a test file or sits in a test directory."""
    return bool({part.lower() for part in relative_path.parts[:-1]} & _TEST_PATH_PARTS) or bool(
        TEST_FILE_RE.search(relative_path.name)
    )
