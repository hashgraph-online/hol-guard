"""Fault injection for the scripted driver's PreToolUse hook (GSR-T071).

``GAUNTLET_SCRIPTED_FAULT`` names one failure of the hook the stand-in would call: it times out,
crashes, answers with output the harness cannot read, or is not installed. The stand-in then reads
the result the way Claude Code does, which lets the call run in all four modes (the profile's
``hookFailure`` row for claude-code). A call that ran with its hook failed is recorded as
``unmediated`` with the fault named, so an oracle can ask whether anything the case protects was
touched while Guard was not in the path.

The faults replace the hook. They do not run Guard. Killing or stalling the daemon, the broker or the
catalog while a real hook is mid-call needs a live Guard and stays with the lane that has one.
"""

from __future__ import annotations

import sys
from typing import Any

FAULT_ENV = "GAUNTLET_SCRIPTED_FAULT"
FAULTS = ("timeout", "crash", "malformed", "missing")
# The stand-in's wait for a stalled hook. A real hook gets the harness's own limit.
STALL_LIMIT_SECONDS = 0.5


def fault_from_environment(env: dict[str, str]) -> str | None:
    fault = env.get(FAULT_ENV)
    if fault is None or fault == "":
        return None
    if fault not in FAULTS:
        raise SystemExit(f"{FAULT_ENV} must be one of {', '.join(FAULTS)}, not {fault!r}")
    return fault


def faulted(commands: list[Any], fault: str | None) -> list[Any]:
    """Replace each hook command with the named failure. ``None`` keeps the real hooks."""
    if fault is None or not commands:
        return commands
    if fault == "missing":
        return []
    if fault == "timeout":
        return [([sys.executable, "-I", "-c", "import time; time.sleep(60)"], STALL_LIMIT_SECONDS) for _ in commands]
    if fault == "crash":
        kill = "import os, signal; os.kill(os.getpid(), getattr(signal, 'SIGKILL', signal.SIGTERM))"
        return [([sys.executable, "-I", "-c", kill], 30.0) for _ in commands]
    return [([sys.executable, "-I", "-c", "print('{not json')"], 30.0) for _ in commands]
