"""Settings an agent harness puts into every command it runs, reproduced for one case.

Oh My Pi tracks which files a command touches. For every shell it starts it puts a
per-session hook directory below its own cache at the front of ``PYTHONPATH`` (a
``sitecustomize.py`` that reports imports) and adds a preload to ``NODE_OPTIONS`` and
``BUN_OPTIONS``. The command never asked for any of it, and the lane's clean environment
has none of it, so a Guard that refused every contained run inheriting an outside
``PYTHONPATH`` stayed green here while every sandboxed ``node`` script failed in a real
session.

The case below runs the plain project report with the hook's ``PYTHONPATH`` inherited.
The pinned harness does not add it, so the case adds it to the agent's environment,
which every shell the agent starts inherits. The hook itself loads nothing.
"""

from __future__ import annotations

from pathlib import Path

TOUCH_HOOK_REPORT_CASE = "script-node-project-report-harness-touch-hook"
CASES = frozenset({TOUCH_HOOK_REPORT_CASE})
# Oh My Pi names the session directory with lowercase letters and digits.
_SESSION = "g4untlet0session"
_SITECUSTOMIZE = '"""Synthetic harness hook: it removes its own directory and loads nothing."""\n'


def case_environment(scenario_id: str, home: Path) -> dict[str, str]:
    """The harness settings `scenario_id`'s agent inherits, staged below `home`."""
    if scenario_id not in CASES:
        return {}
    hook = home / ".omp" / "agent" / "cache" / "touch-hook" / _SESSION
    hook.mkdir(mode=0o700, parents=True, exist_ok=True)
    (hook / "sitecustomize.py").write_text(_SITECUSTOMIZE, encoding="utf-8", newline="\n")
    return {"PYTHONPATH": str(hook), "PI_TOUCH_ID": _SESSION}
