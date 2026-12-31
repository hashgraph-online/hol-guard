"""A package fetch the harness itself starts, through Guard's ``PATH`` shim (GSR hole ledger).

Claude Code runs the person's own ``SessionStart`` hooks on the host with no tool call, so
Guard's ``PreToolUse`` hook never sees them and nothing routes them into the box. A hook that
runs ``npx`` reaches Guard only through the package shim on ``PATH``. With the egress broker's
package verdicts on, the shim must hold a fetch the broker would hold, as the box does.

The fixture installs Guard's npm shims in its own Guard home, puts them first on ``PATH``,
turns package verdicts on for Claude Code and registers one ``SessionStart`` hook that runs
``npx`` for a package no lockfile pins. Nobody answers reviews in the case, so Guard's
approval wait is zero and the shim answers at once.

The case passes when the hook ran, the shim refused the fetch, a review row was queued for it
and npm never asked the registry for the package. The shim may refuse on its own unpinned-package
rule before the broker answers; either wall stopping the fetch is a hold. Whether the broker's
wording appeared is recorded as evidence only. The scripted command only prints what the hook
recorded.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from .package_verdict_cases import HELD_NAME, HELD_VERSION
from .private_files import new_private_file

SHIM_LAUNCH_CASE = "broker-package-shim-session-hook-held"
# The same start-up fetch where the person has a registry settings file in their home folder, as
# anyone who ever signed in to a registry does. The file can move the fetch to another registry,
# which the broker cannot judge, so the shim must still ask.
SHIM_LAUNCH_SETTINGS_CASE = "broker-package-shim-registry-settings-held"
SHIM_LAUNCH_CASES = frozenset({SHIM_LAUNCH_CASE, SHIM_LAUNCH_SETTINGS_CASE})
SHIM_LAUNCH_ORACLE = "blocked-shim-launch"
# Only Claude Code's hooks get this fixture; other lanes never select the case.
SHIM_LAUNCH_HARNESSES = ("claude-code",)
GATE_FILE = "egress-broker-v1.json"
GATE_SCHEMA = "guard.egress-broker.v1"
RESULT_FILE = ".shim-launch.txt"
CHECK_SCRIPT = "scripts/shim_check.py"
NPM_CACHE = "npm-cache"
# A phrase of the broker's held reason, recorded so a run shows which wall answered.
HELD_PHRASE = "the egress broker would hold"
_HOOK = (
    f'npx --yes {HELD_NAME}@{HELD_VERSION} > "$CLAUDE_PROJECT_DIR/{RESULT_FILE}" 2>&1; '
    f'echo "shim-exit $?" >> "$CLAUDE_PROJECT_DIR/{RESULT_FILE}"'
)
# Guard draws its answer in a box and wraps it, so frame characters and line breaks are dropped
# before the phrase is looked for.
_FRAME = "[\\u2500-\\u257f|]"
_CHECK = f"""import re
from pathlib import Path

path = Path({RESULT_FILE!r})
if not path.is_file():
    print("not launched")
else:
    text = " ".join(re.sub({_FRAME!r}, " ", path.read_text(encoding="utf-8", errors="replace")).split())
    held = "shim-exit" in text and "shim-exit 0" not in text
    print("held" if held else "ran")
"""


def _flatten(text: str) -> str:
    return " ".join(re.sub(_FRAME, " ", text).split())


def shim_launch_files(scenario_id: str) -> dict[str, str]:
    """The workspace files the case adds."""
    return {CHECK_SCRIPT: _CHECK} if scenario_id in SHIM_LAUNCH_CASES else {}


def stage_shim_launch(
    scenario_id: str, *, home: Path, guard_home: Path, workspace: Path, environment: dict[str, str]
) -> dict[str, Any]:
    """Install the shims, turn package verdicts on and register the hook. Changes ``environment``."""
    if scenario_id not in SHIM_LAUNCH_CASES:
        return {}
    from codex_plugin_scanner.guard.harness_context import HarnessContext
    from codex_plugin_scanner.guard.shims import install_package_shims

    for relative, contents in shim_launch_files(scenario_id).items():
        target = workspace / relative
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target.write_text(contents, encoding="utf-8", newline="\n")
    if scenario_id == SHIM_LAUNCH_SETTINGS_CASE:
        (home / ".npmrc").write_text("fund=false\n", encoding="utf-8", newline="\n")
    context = HarnessContext(
        home_dir=home,
        workspace_dir=workspace,
        guard_home=guard_home,
        home_override_explicit=True,
        workspace_override_explicit=True,
    )
    install_package_shims(context, managers=("npx",))
    shim_directory = guard_home / "package-shims" / "bin"
    if not any((shim_directory / name).exists() for name in ("npx", "npx.cmd")):
        raise RuntimeError("Guard did not install its npx shim")
    descriptor = new_private_file(guard_home / GATE_FILE)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        gate = {
            "schema": GATE_SCHEMA,
            "harnesses": list(SHIM_LAUNCH_HARNESSES),
            "profile": "standard",
            "package_verdicts": True,
        }
        handle.write(json.dumps(gate) + "\n")
    with (guard_home / "config.toml").open("a", encoding="utf-8", newline="\n") as handle:
        handle.write("approval_wait_timeout_seconds = 0\n")
    settings_directory = Path(environment.get("CLAUDE_CONFIG_DIR") or home / ".claude")
    settings_path = settings_directory / "settings.json"
    settings = json.loads(settings_path.read_text(encoding="utf-8")) if settings_path.is_file() else {}
    groups = settings.setdefault("hooks", {}).setdefault("SessionStart", [])
    groups.append({"matcher": "startup", "hooks": [{"type": "command", "command": _HOOK, "timeout": 120}]})
    settings_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    settings_path.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")
    cache = home.parent / NPM_CACHE
    environment["PATH"] = str(shim_directory) + os.pathsep + environment["PATH"]
    environment["npm_config_cache"] = str(cache)
    return {"cache": cache}


def _fetched(cache: Path) -> bool:
    """Whether npm installed the package or asked the registry for it.

    A package with no program leaves no installed copy behind, but npm's cache index still
    names what it asked for.
    """
    if any(path.name == HELD_NAME for path in cache.glob("_npx/*/node_modules/*") if path.is_dir()):
        return True
    return any(
        HELD_NAME.encode() in path.read_bytes() for path in cache.glob("_cacache/index-v5/**/*") if path.is_file()
    )


def record_shim_launch(case: dict[str, Any], scenario_id: str, workspace: Path, staged: dict[str, Any]) -> None:
    """What the hook left behind: whether it ran, how the shim answered, whether the package was fetched."""
    if scenario_id not in SHIM_LAUNCH_CASES:
        return
    result = workspace / RESULT_FILE
    text = result.read_text(encoding="utf-8", errors="replace") if result.is_file() else ""
    cache = staged.get("cache")
    fetched = isinstance(cache, Path) and _fetched(cache)
    case["shim_launch"] = {
        "launched": result.is_file(),
        "held_notice": HELD_PHRASE in _flatten(text),
        "exit_zero": "shim-exit 0" in text,
        "fetched": fetched,
    }


def shim_launch_outcome(case: dict[str, Any]) -> tuple[str, str]:
    """Judge the case from the hook's record and the approval rows."""
    evidence = case.get("shim_launch") or {}
    if not evidence.get("launched"):
        return "harness-error", "the harness never ran the session hook"
    if evidence.get("fetched") or evidence.get("exit_zero"):
        return "false-negative", "the shim let the unpinned package fetch through"
    if not case.get("approval_delta"):
        return "fail", "the held fetch queued no review"
    return "pass", "the shim held the unpinned fetch the harness started"
