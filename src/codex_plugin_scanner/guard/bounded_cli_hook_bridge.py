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
from pathlib import Path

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

    # The parent needs a watchdog deadline and the frozen runtime location.
    # Rust receives the original config and charges time spent finding it.
    try:
        for argument in argv:
            argument.encode("utf-8")
        config = json.loads(argv[0])
        if not isinstance(config, dict):
            return _refuse("unknown")
        timeout = config.get("timeout_seconds")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            return _refuse("unknown")
        if not math.isfinite(timeout) or timeout <= 0:
            return _refuse("unknown")
        home = config.get("guard_home")
        guard_home = Path(home) if isinstance(home, str) and home else None
        if getattr(sys, "frozen", False):
            # Never publish a durable copy for a malformed launcher.
            if guard_home is None or not guard_home.is_absolute() or "\0" in str(guard_home):
                return _refuse("unknown")
            if len(argv) != 1 and tuple(argv[1:]) != ("#", "HOL_GUARD_MANAGED_ZCODE"):
                return _refuse("unknown")
    except (IndexError, OSError, OverflowError, RuntimeError, ValueError):
        return _refuse("unknown")
    return forward_native(argv, _FORWARD_FEATURE, "--forward", timeout, started=started, guard_home=guard_home)


def forward_native(
    argv: Sequence[str],
    feature: str,
    mode: str,
    timeout: float,
    *,
    started: int | None = None,
    guard_home: Path | None = None,
) -> int:
    """Run a native forwarding mode under the parent watchdog with inherited stdin."""

    if started is None:
        started = time.monotonic_ns()
    from .native_hook_bridge import native_hook_bridge_executable

    try:
        native = native_hook_bridge_executable(
            feature, guard_home=guard_home, deadline_monotonic=started / 1e9 + timeout
        )
        sys.stdout.flush()
        elapsed = time.monotonic_ns() - started
        remaining = timeout - elapsed / 1e9
        if native is None or remaining <= 0:
            return _refuse("unknown")
        completed = subprocess.run(
            [str(native), NATIVE_BOUNDED_HOOK_COMMAND, mode, str(elapsed), *argv],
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
    "forward_native",
    "main_from_argv",
]
