"""Scratch logs and trailing reports for the Windows workspace sink.

The planner reads `run > /tmp/<name>.log` as a scratch log in the profile's
temporary folder, and `... && echo CLEAN || echo FAILED` after it as a report.
Both are decided natively; the sink checks the folder again here before it
writes, and prints the report's arm once the run's status is known.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from .contained_wrapper import OutputFilter


def temporary_folder() -> Path | None:
    """The one folder `TEMP` and `TMP` both name, or `None`.

    Each variable is resolved on its own, so two spellings of the same folder
    (a trailing separator, a different case) still agree, as they do natively.
    """
    resolved: set[Path] = set()
    for name in ("TEMP", "TMP"):
        folder = os.environ.get(name)
        if not folder:
            return None
        try:
            resolved.add(Path(folder).resolve(strict=True))
        except OSError:
            return None
    return next(iter(resolved)) if len(resolved) == 1 else None


def in_temporary_folder(named: Path, parent: Path) -> bool:
    """Whether a scratch log names a plain, visible entry directly in the
    temporary folder."""
    return bool(named.name) and not named.name.startswith(".") and named.is_absolute() and parent == temporary_folder()


def report_only(filtered: OutputFilter) -> bool:
    """Whether the output handling is no more than a report's labels: nothing
    is merged, filtered or labelled with a status."""
    return (
        filtered.kind == "all"
        and not filtered.merge_stderr
        and not filtered.stages
        and filtered.status_label is None
        and not filtered.status_from_core
    )


def report_status(filtered: OutputFilter, exit_code: int) -> int:
    """Print the report's arm for `exit_code` and return the shell's status:
    the echo's own when an arm printed, the run's otherwise."""
    line = filtered.status_line(exit_code)
    if line is None:
        return exit_code
    sys.stdout.write(line)
    sys.stdout.flush()
    return 0
