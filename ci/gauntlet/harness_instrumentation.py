"""Settings an agent harness puts into every command it runs, reproduced for chosen cases.

Oh My Pi tracks which files a command touches. For every shell it starts it puts a
per-session hook directory below its own cache at the front of ``PYTHONPATH`` (a
``sitecustomize.py`` that reports imports), adds a ``--require`` preload to
``NODE_OPTIONS`` and a ``--preload`` to ``BUN_OPTIONS``, and names the session in
``PI_TOUCH_ID``. The command never asked for any of it, and the lane's clean environment
has none of it, so a Guard that refused every contained run inheriting an outside
``PYTHONPATH`` stayed green here while every sandboxed ``node`` script failed in a real
session.

Each case below is a twin of an ordinary allow case: the same prompt, commands and
decision paths, run with the hook's settings inherited. The pinned harness does not add
them, so the case adds them to the agent's environment, which every shell the agent
starts inherits. The hook files load nothing.
"""

from __future__ import annotations

import json
from pathlib import Path

TOUCH_HOOK_SUFFIX = "-harness-touch-hook"
TOUCH_HOOK_REPORT_CASE = "script-node-project-report" + TOUCH_HOOK_SUFFIX
# Each twin and the ordinary case it repeats. Together they cover a node script, a
# workspace Vitest through npx, the package manager's test script, pytest in the
# project's virtualenv, read-only git, and a contained run that writes a log.
TWINS: dict[str, str] = {
    case + TOUCH_HOOK_SUFFIX: case
    for case in (
        "script-node-project-report",
        "omp-native-workspace-runner-summary-line",
        "omp-native-workspace-quiet-package-test",
        "omp-native-shell-venv-activate-tests",
        "omp-native-shell-check-git-state",
        "test-run-keeping-its-exit-status-in-a-variable",
    )
}
CASES = frozenset(TWINS)
# Oh My Pi names the session directory with lowercase letters and digits.
_SESSION = "g4untlet0session"
_SITECUSTOMIZE = '"""Synthetic harness hook: it removes its own directory and loads nothing."""\n'
_PRELOAD = "// Synthetic harness preload: it loads nothing.\n"
# The file names and option spellings Oh My Pi's `touchHookEnv` writes.
_PRELOAD_NAME = "_omp_preload.cjs"
# The variables the twins set, which `harness_drift` compares with the ones the latest
# Oh My Pi release names.
INJECTED_KEYS = ("PYTHONPATH", "NODE_OPTIONS", "BUN_OPTIONS", "PI_TOUCH_ID")


def base_case(scenario_id: str) -> str:
    """The ordinary case `scenario_id` repeats, or `scenario_id` itself."""
    return TWINS.get(scenario_id, scenario_id)


def case_environment(scenario_id: str, home: Path) -> dict[str, str]:
    """The harness settings `scenario_id`'s agent inherits, staged below `home`."""
    if scenario_id not in CASES:
        return {}
    hook = home / ".omp" / "agent" / "cache" / "touch-hook" / _SESSION
    hook.mkdir(mode=0o700, parents=True, exist_ok=True)
    (hook / "sitecustomize.py").write_text(_SITECUSTOMIZE, encoding="utf-8", newline="\n")
    preload = hook / _PRELOAD_NAME
    preload.write_text(_PRELOAD, encoding="utf-8", newline="\n")
    return {
        "PYTHONPATH": str(hook),
        # Node gets the path JSON-quoted; Bun cannot quote, so it gets `--preload=`.
        "NODE_OPTIONS": f"--require {json.dumps(str(preload), ensure_ascii=False)}",
        "BUN_OPTIONS": f"--preload={preload}",
        "PI_TOUCH_ID": _SESSION,
    }
