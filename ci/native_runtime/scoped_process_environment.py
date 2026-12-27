"""Set environment variables in this process for a bounded step, then put them back."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Callable, Mapping


def apply_process_environment(environment: Mapping[str, str] | None) -> Callable[[], None]:
    """Set ``environment`` in ``os.environ`` and return a callable that restores the old values.

    A name that was unset before is removed again on restore. Python caches the
    temporary folder the first time it is asked for one, so a step that sets
    ``TEMP``, ``TMP`` or ``TMPDIR`` could leave that cache pointing at its own folder
    long after the folder is gone; restore puts the cache back as well.
    """
    saved = {name: os.environ.get(name) for name in environment or {}}
    saved_tempdir = tempfile.tempdir
    os.environ.update(environment or {})

    def restore() -> None:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        tempfile.tempdir = saved_tempdir

    return restore
