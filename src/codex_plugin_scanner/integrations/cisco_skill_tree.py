"""Bound directory discovery and reconcile recursive skill reports inside the scanner subprocess."""

import os
import stat
from pathlib import Path


def _unreadable(error: OSError) -> None:
    raise error


def skill_directories(root: Path) -> set[str]:
    """Reject links before vendor discovery, which can follow a link to an external skill."""
    expected: set[str] = set()
    for index, (parent, dirs, files) in enumerate(os.walk(root, onerror=_unreadable)):
        if index >= 100_000:
            raise ValueError("Skill directory limit exceeded")
        directory = Path(parent)
        for name in dirs:
            child = directory / name
            if name == "SKILL.md" or child.is_symlink() or not child.resolve(strict=True).is_relative_to(root):
                raise ValueError("Unsafe skill directory")
        if any((directory / name).is_symlink() for name in files):
            raise ValueError("Unsafe skill file")
        # Match the analyzer's filesystem lookup, including case-insensitive volumes.
        try:
            mode = (directory / "SKILL.md").lstat().st_mode
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(mode):
            raise ValueError("Unsafe skill manifest")
        expected.add(str(directory))
    return expected


def verify_skill_directories(expected: set[str], payload: object) -> dict[str, object]:
    """Keep findings but mark the report incomplete if a directory was missed or counted twice."""
    if not isinstance(payload, dict):
        return {}
    rows = payload.get("results")
    summary = payload.get("summary")
    if isinstance(rows, list) and isinstance(summary, dict):
        paths = [row["skill_path"] for row in rows if isinstance(row, dict) and isinstance(row.get("skill_path"), str)]
        if len(paths) != len(rows) or len(paths) != len(expected) or set(paths) != expected:
            summary["completed"] = False
    return payload
