"""Give a Guard daemon hosted in this process the home folder it serves.

An installed daemon runs as the person it protects, so its process and the hooks
it answers share one home. A lane hosts the daemon in its own process, whose home
belongs to whoever runs the lane. The native fast path refuses to answer while
the two differ, so every hook takes the slow route and the lane does not drive the
path an installed Guard uses.

Only the fast path's own lookup is replaced. ``HOME`` stays as it was, because the
lane still reads the operator's agent login from it.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

_installed_lookup: Callable[[], str] | None = None


def serve_home(home: Path | None) -> None:
    """Answer the fast path's home lookup with ``home``, or put its own lookup back."""
    global _installed_lookup

    from codex_plugin_scanner.guard import native_policy_snapshot_direct_lane as lane

    if _installed_lookup is None:
        # An older installed Guard has no such lookup, and then nothing to correct.
        _installed_lookup = getattr(lane, "daemon_home_dir", None)
    if _installed_lookup is None:
        return
    served = None if home is None else str(home.expanduser().resolve(strict=False))
    lane.daemon_home_dir = _installed_lookup if served is None else lambda: served
