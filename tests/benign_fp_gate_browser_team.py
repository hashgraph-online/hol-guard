"""BPN-T099: gate rows that run with one browser team key set in the Guard home config.

``team-site-blocked`` lists the row's site under ``browser_blocked_sites``; ``team-read-list`` lists
it under ``browser_read_sites``. The relay reads the keys from the file on every call, so the row
needs no new policy snapshot.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

TEAM_SITE_BLOCKED = "team-site-blocked"
TEAM_READ_LIST = "team-read-list"
_SITE = "docs.example.test"
_KEYS = {TEAM_SITE_BLOCKED: "browser_blocked_sites", TEAM_READ_LIST: "browser_read_sites"}
TEAM_STATES = frozenset(_KEYS)


@contextmanager
def team_key_set(state: str, guard_home: Path) -> Iterator[None]:
    """Hold the row's key in the home config for the row, then put the file back as it was."""
    key = _KEYS.get(state)
    if key is None:
        yield
        return
    config = guard_home / "config.toml"
    previous = config.read_text(encoding="utf-8") if config.exists() else None
    # A top-level key must come before the first table.
    config.write_text(f'{key} = ["{_SITE}"]\n{previous or ""}', encoding="utf-8")
    try:
        yield
    finally:
        if previous is None:
            config.unlink()
        else:
            config.write_text(previous, encoding="utf-8")
