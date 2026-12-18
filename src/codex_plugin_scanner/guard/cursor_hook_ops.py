"""Cursor's hook ops the Guard process runs outside an install.

The native ``harness_adapter`` kind owns Cursor's hooks, their health and the
rebind decision. This module asks it, publishes the hooks-only plan under the
install transaction, and hands the legacy frozen launch to the native bridge
after the runtime verifies the managed hook path.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections.abc import Sequence
from contextlib import suppress
from pathlib import Path
from typing import Any

from .harness_context import HarnessContext
from .native_harness_client import ask, supports_cursor_reconciliation

_HARNESS = "cursor"
_FROZEN_BRIDGE = "cursor-hook-frozen"
_FROZEN_BRIDGE_FEATURE = "cursor-hook-frozen-v1"
_FROZEN_MANAGED_BRIDGE = "cursor-hook-frozen-managed"
_FROZEN_MANAGED_FEATURE = "cursor-hook-frozen-managed-v1"
_FROZEN_ENV_PREFIX = "HOL_GUARD_CURSOR_CAPTURED_"
_FROZEN_CWD_ENV = "HOL_GUARD_CURSOR_FROZEN_CWD"
_FROZEN_BUDGET_ENV = "HOL_GUARD_CURSOR_FROZEN_BUDGET_MS"
# The installed Cursor entry gives its hook 45 seconds.
_HOOK_TIMEOUT_SECONDS = 45.0
_FROZEN_EXIT_GRACE_SECONDS = 0.25


def _cursor_ask(
    op: str, context: HarnessContext, *, timeout_seconds: float | None = None, **fields: Any
) -> dict[str, Any]:
    """Run one op; the native runtime probes the Cursor CLI itself."""
    return ask(op, context, harness=_HARNESS, timeout_seconds=timeout_seconds, **fields)


def _manifest(answer: dict[str, Any]) -> dict[str, object]:
    return json.loads(str(answer["manifest"]))


def install_cursor_hooks(context: HarnessContext, *, actor: str = "cursor-hooks") -> dict[str, object]:
    """Install only Cursor's native hooks and the script they run.

    The native runtime holds the installation transaction, publishes the plan, then requires the hooks Cursor
    now reads to be Guard's.
    """
    from .cli.native_managed_install import ask_managed

    return _manifest(ask_managed("cursor_hooks_install", context, [], actor=actor))


def rebind_stale_cursor_hooks(guard_home: Path, *, home_dir: Path) -> dict[str, object]:
    """Rewrite managed Cursor hooks that still bake a pruneable Core path or an outdated script."""
    from .cli.native_managed_install import ask_managed
    from .runtime_transition import TransitionError

    context = HarnessContext(home_dir=home_dir, guard_home=guard_home, workspace_dir=None)
    try:
        if not supports_cursor_reconciliation():
            return {"rebound": False, "reason": "cursor_hook_reconciliation_unsupported"}
        return ask_managed("cursor_hooks_reconcile", context, [], actor="cursor-hook-rebind")
    except (OSError, RuntimeError, ValueError, TransitionError) as error:
        return {"rebound": False, "reason": "cursor_hook_script_rebind_failed", "error": str(error)}


def cursor_native_hook_state(context: HarnessContext) -> dict[str, object]:
    """Cursor's registration, scripts and the attested CLI identity they name."""
    return json.loads(str(_cursor_ask("hook_state", context)["state"]))


def cursor_runtime_hooks_verified(context: HarnessContext) -> bool | None:
    """Whether live Cursor hooks still intercept Guard's blocking events."""
    verified = _cursor_ask("health", context)["verified"]
    return verified if isinstance(verified, bool) else None


def run_frozen_cursor_hook(argv: Sequence[str]) -> int:
    """Hand a legacy frozen Cursor launch to the native bridge."""
    from .hook_review.hook_fail_closed import CURSOR_FROZEN
    from .native_hook_bridge import native_hook_bridge_executable
    from .native_runtime import _isolated_environment_with

    if not argv:
        return 2
    deadline = time.monotonic() + _HOOK_TIMEOUT_SECONDS
    home = Path.home()
    context = HarnessContext(home_dir=home, guard_home=home / ".hol-guard", workspace_dir=None)

    def legacy_plan() -> dict[str, Any] | None:
        try:
            result = _cursor_ask(
                "frozen_hook_script",
                context,
                script=str(argv[0]),
                args=list(argv[1:]),
                timeout_seconds=deadline - time.monotonic(),
            )
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            return None
        return result if result.get("accepted") is True else None

    plan = None

    def unavailable() -> int:
        accepted = plan if plan is not None else legacy_plan()
        if accepted is None:
            return 3
        key = accepted.get("unavailable")
        output, code = CURSOR_FROZEN.get(key if isinstance(key, str) else "", CURSOR_FROZEN["deny"])
        sys.stdout.write(output)
        return code

    native = None
    bridge = _FROZEN_BRIDGE
    if bool(getattr(sys, "frozen", False)):
        with suppress(OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            native = native_hook_bridge_executable(
                _FROZEN_MANAGED_FEATURE, guard_home=context.guard_home, deadline_monotonic=deadline
            )
        if native is not None:
            bridge = _FROZEN_MANAGED_BRIDGE
    if native is None:
        plan = legacy_plan()
        if plan is None:
            return 3

    try:
        if native is None:
            native = native_hook_bridge_executable(
                _FROZEN_BRIDGE_FEATURE, guard_home=context.guard_home, deadline_monotonic=deadline
            )
        if native is None:
            return unavailable()
        # The loader sees the isolated environment. The bridge reads the
        # original variables as data when it stamps the hook.
        environment = _isolated_environment_with(("HOL_GUARD_DESKTOP", "HOL_GUARD_DESKTOP_HOOK_PROXY"))
        environment.update((f"{_FROZEN_ENV_PREFIX}{name}", value) for name, value in os.environ.items())
        environment[_FROZEN_CWD_ENV] = os.getcwd()
        remaining = deadline - time.monotonic()
        budget_ms = int((remaining - _FROZEN_EXIT_GRACE_SECONDS) * 1_000)
        if budget_ms <= 0:
            return unavailable()
        environment[_FROZEN_BUDGET_ENV] = str(budget_ms)
        completed = subprocess.run(
            [str(native), bridge, sys.executable, "__guard-cursor-hook", *argv],
            cwd=native.parent,
            env=environment,
            stdout=subprocess.PIPE,
            encoding="utf-8",
            timeout=remaining,
            check=False,
        )
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return unavailable()
    if bridge == _FROZEN_MANAGED_BRIDGE and completed.returncode == 3 and not completed.stdout:
        return 3
    if completed.returncode not in (0, 2):
        return unavailable()
    try:
        response = json.loads(completed.stdout)
    except (ValueError, RecursionError):
        return unavailable()
    if not isinstance(response, dict):
        return unavailable()
    sys.stdout.write(completed.stdout)
    return completed.returncode


__all__ = [
    "cursor_native_hook_state",
    "cursor_runtime_hooks_verified",
    "install_cursor_hooks",
    "rebind_stale_cursor_hooks",
    "run_frozen_cursor_hook",
]
