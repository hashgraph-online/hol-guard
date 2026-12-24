"""The folder the scripted stand-in reports to Guard's hooks, spelled as its launcher spelled it.

Claude Code reports the folder it was started in the way the shell spelled it. ``Path.cwd()``
always resolves links, so a case started in a linked folder would never send Guard the linked
spelling it exists to test. A launcher names that spelling in ``PWD``.

Only the standard library is used: the stand-in loads this file under ``python -I``.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path


def session_folder(environment: Mapping[str, str]) -> Path:
    """``PWD`` when it is absolute and names the current folder, else the resolved current folder."""
    resolved = Path.cwd()
    spelled = environment.get("PWD", "")
    if not os.path.isabs(spelled):
        return resolved
    try:
        same = os.path.samefile(spelled, resolved)
    except (OSError, ValueError):
        return resolved
    return Path(spelled) if same else resolved
