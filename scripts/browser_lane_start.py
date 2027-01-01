"""How long the browser checks wait for the agent's server, and how often they start it."""

from __future__ import annotations

import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

from bench_browser_relay import start
from browser_lane_windows import program
from warm_path_probes import _ProxySession

# Guard's relay may keep a call open while the person answers its card, and then gives the browser
# server its own time to answer. A call that is still open after this ends the check.
ANSWER_SECONDS = 180.0
# Guard's relay ends a server that is not up in 30 seconds. An agent's person then starts it again.
# No call is made before the server is up, so a new start changes nothing that the checks judge.
_STARTS = 3
# What ``hol-guard install`` says when one of its own processes did not answer in time. It stops
# safely then, and the person runs it again.
_BUSY = ("native_approval_gate_unavailable", "windows_user_profile_unavailable")
_BUSY_PAUSE_SECONDS = 5.0
_FETCH_SECONDS = 600
# What Guard's relay says when the browser server left a call unanswered for 30 seconds. The relay
# ends that server then.
_SILENT = "timed out waiting for the MCP server"
_Row = TypeVar("_Row")


def silent(error: RuntimeError) -> bool:
    """Whether a call ended because the browser server gave no answer in time."""

    return _SILENT in str(error)


def heard(step: Callable[[int], _Row], restart: Callable[[], object]) -> _Row:
    """Do one step, again with a new browser server when the old one went silent in it.

    Any other failure ends the check. ``step`` gets the number of its try. It must report harm that
    was done before the silence as its result, because a step that raises is done again.
    """

    for number in range(_STARTS):
        try:
            return step(number)
        except RuntimeError as error:
            if number == _STARTS - 1 or not silent(error):
                raise
            print(f"the browser server went silent, {_STARTS - 1 - number} left: {str(error)[:200]}", file=sys.stderr)
        restart()
    raise AssertionError("unreachable")


def relayed_package(entry: dict[str, object]) -> str:
    """The npm package Guard's relay starts, as the settings entry names it. ``npx`` files it by that text."""

    words = [str(word) for word in entry.get("args", [])]  # type: ignore[union-attr]
    given = [word.removeprefix("--arg=") for word in words if word.startswith("--arg=")]
    packages = [word for word in given if not word.startswith("-")]
    if "npx" not in words or not packages:
        raise RuntimeError("the relay's settings entry names no npm package")
    return packages[0]


def fetched(package: str, env: dict[str, str], folder: Path) -> None:
    """Put the browser server where ``npx`` looks for it behind Guard's relay, before the relay runs.

    The relay sets npm's cache to ``.npm`` in the home on every system. That is not npm's own place on
    Windows, so the setting is given here too. A download that the relay's 30 seconds cut short leaves
    half a package, and no later start gets past it.
    """

    cache = Path(env["HOME"]) / ".npm"
    settings = {name: value for name, value in env.items() if name.lower() != "npm_config_cache"}
    settings["npm_config_cache"] = str(cache)
    argv = program(["npx", "-y", package, "--version"], settings)
    done = subprocess.run(
        argv, env=settings, cwd=folder, capture_output=True, text=True, timeout=_FETCH_SECONDS, check=False
    )
    if done.returncode != 0:
        raise RuntimeError(f"npx could not fetch {package}: {(done.stderr or done.stdout)[-300:]}")
    if not any((cache / "_npx").glob("*/node_modules")):
        raise RuntimeError(f"npx put {package} in another folder than the relay's")


def installed(install: Callable[[], object]) -> None:
    """Run the install again when Guard says it was too busy. Any other failure ends the check."""

    for left in reversed(range(_STARTS)):
        try:
            install()
            return
        except RuntimeError as error:
            if not left or not any(code in str(error) for code in _BUSY):
                raise
            print(f"Guard was too busy to install, {left} left", file=sys.stderr)
        time.sleep(_BUSY_PAUSE_SECONDS)


def started(open_session: Callable[[], _ProxySession]) -> _ProxySession:
    """A session whose server is up. A failed start is reported, and the last one ends the check."""

    for left in reversed(range(_STARTS)):
        session = open_session()
        try:
            start(session)
        except (OSError, RuntimeError, TimeoutError) as error:
            session.close()
            if not left:
                raise
            print(f"the browser server did not start, {left} left: {str(error)[:200]}", file=sys.stderr)
        else:
            return session
    raise AssertionError("unreachable")
