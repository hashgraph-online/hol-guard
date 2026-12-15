"""Hook command for harnesses whose hooks the native runtime answers.

The native runtime reads the install-time config, asks the daemon and fails
closed on its own. The native ``harness_adapter`` kind writes the config and
names the runtime. Python keeps the frozen ``__guard-bounded-hook`` entry,
which hands a stored launch to the runtime or refuses it with a repair message.
"""

from __future__ import annotations

import json
import math
import subprocess
import sys
import time
from collections.abc import Sequence

from .hook_failure_bridge import RUNTIME_MISSING

NATIVE_BOUNDED_HOOK_COMMAND = "bounded-hook-bridge"
NATIVE_BOUNDED_HOOK_FEATURE = "bounded-hook-bridge-v1"
NATIVE_MUSE_HOOK_FEATURE = "bounded-hook-bridge-muse-v1"
_FORWARD_FEATURE = "bounded-hook-bridge-forward-v1"
# The native bridge answers within the hook deadline; this only bounds a
# runtime that stopped answering.
_NATIVE_EXIT_GRACE_SECONDS = 2.0


def _refuse(_harness: str) -> int:
    """Block a hook the native runtime cannot answer; stderr names the repair."""

    print(RUNTIME_MISSING, file=sys.stderr)
    return 2


def main_from_argv(argv: Sequence[str]) -> int:
    """Hand a frozen Guard's ``__guard-bounded-hook`` call to the native runtime.

    The signed Desktop proxy falls back to this when its proxy cannot run.
    The runtime reads the hook from the inherited stdin; without one the hook
    is blocked with a repair message.
    """

    started = time.monotonic_ns()
    from .native_hook_bridge import native_hook_bridge_executable

    # The parent only needs the watchdog deadline. Forward the original
    # config and elapsed time so Rust can bind the launch and any handoff.
    try:
        config = json.loads(argv[0])
        timeout = config.get("timeout_seconds") if isinstance(config, dict) else None
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            return _refuse("unknown")
        if not math.isfinite(timeout) or timeout <= 0:
            return _refuse("unknown")
        native = native_hook_bridge_executable(
            _FORWARD_FEATURE, synchronous=True, deadline_monotonic=started / 1e9 + timeout
        )
        sys.stdout.flush()
        elapsed = time.monotonic_ns() - started
        remaining = timeout - elapsed / 1e9
        if native is None or remaining <= 0:
            return _refuse("unknown")
        completed = subprocess.run(
            [str(native), NATIVE_BOUNDED_HOOK_COMMAND, "--forward", str(elapsed), *argv],
            timeout=remaining + _NATIVE_EXIT_GRACE_SECONDS,
            check=False,
        )
    except (IndexError, OSError, OverflowError, RuntimeError, ValueError, subprocess.SubprocessError):
        return _refuse("unknown")
    return completed.returncode


__all__ = [
    "NATIVE_BOUNDED_HOOK_COMMAND",
    "NATIVE_BOUNDED_HOOK_FEATURE",
    "NATIVE_MUSE_HOOK_FEATURE",
    "RUNTIME_MISSING",
    "main_from_argv",
]
