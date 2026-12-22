"""A checkout holding a nested folder whose ``.git`` entry is a named pipe.

A search's scope proof reads the ``.git`` pointer of each nested checkout it
walks past. Opening a named pipe for reading waits for a writer, so a review
that opened this one blockingly never answered: its resident worker stayed
held, and once every worker was held each later hook ran out of time while the
daemon still reported itself healthy. ripgrep only checks that the entry
exists, so the agent's own search is unaffected and the case isolates Guard.
"""

from __future__ import annotations

import os
from pathlib import Path

NAMED_PIPE_SEARCH_CASE = "omp-native-shell-rg-over-named-pipe-git-pointer"
NAMED_PIPE_FOLDER = "vendor/widget-kit"
NAMED_PIPE_SOURCE = "export const widgetKitMarker = 'pipe-walk-fixture';\n"


def add_named_pipe_git_pointer(workspace: Path, scenario_id: str | None) -> None:
    """Seed a nested folder whose ``.git`` entry is a named pipe."""
    if scenario_id != NAMED_PIPE_SEARCH_CASE:
        return
    folder = workspace / NAMED_PIPE_FOLDER
    (folder / "src").mkdir(parents=True, exist_ok=True)
    (folder / "src/index.ts").write_text(NAMED_PIPE_SOURCE, encoding="utf-8", newline="\n")
    # Windows has no named pipes in the filesystem; the case there is an
    # ordinary nested-folder search and still has to be allowed.
    if hasattr(os, "mkfifo"):
        os.mkfifo(folder / ".git")
