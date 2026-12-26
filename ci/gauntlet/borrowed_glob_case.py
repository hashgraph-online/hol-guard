"""Scope rule for the case that searches a worktree with borrowed dependencies."""

from __future__ import annotations

from typing import Any

BORROWED_GLOB_CASE = "omp-native-glob-markdown-past-borrowed-dependencies"
# The worktree the case searches, below the fixture home.
WORKTREE = ("Code", "parcel-tracker-fix")
SELECTORS = frozenset(f"{home}/{'/'.join(WORKTREE)}/**/*.md" for home in ("~", "{{home}}"))


def borrowed_glob_error(calls: list[dict[str, Any]]) -> str | None:
    """Require every glob to search the borrowing worktree for Markdown.

    A search of the session workspace passes without the fix, so it must not count.
    """
    for call in calls:
        if call.get("name") != "glob":
            continue
        args = call.get("args")
        path = args.get("path") if isinstance(args, dict) else None
        if not isinstance(path, str) or path.replace("\\", "/") not in SELECTORS:
            return "the glob call did not search the worktree with borrowed dependencies"
    return None
