"""Cursor's hook ops the Guard process runs outside an install.

The native ``harness_adapter`` kind owns Cursor's hooks, their health and the
rebind decision. This module asks it for state and reconciliation, and hands
the legacy frozen launch to the native bridge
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


def _cursor_ask(
    op: str, context: HarnessContext, *, timeout_seconds: float | None = None, **fields: Any
) -> dict[str, Any]:
    """Run one op; the native runtime probes the Cursor CLI itself."""
    return ask(op, context, harness=_HARNESS, timeout_seconds=timeout_seconds, **fields)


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


def run_frozen_cursor_hook(argv: Sequence[str]) -> int:
    """Hand a legacy frozen Cursor launch to the native bridge."""
    from .hook_review.hook_fail_closed import CURSOR_FROZEN, CURSOR_LAUNCH, CURSOR_REPLIES
    from .native_hook_availability import _same_field, projected_route
    from .native_runtime import _isolated_environment_with, persistent_executable, runtime_for_call
    from .strict_json_pairs import unique_json_object

    if not argv:
        return 2
    deadline = time.monotonic() + CURSOR_LAUNCH["timeout_seconds"]
    home = Path.home()
    context = HarnessContext(home_dir=home, guard_home=home / ".hol-guard", workspace_dir=None)

    # Prepare the event-specific reply before the subprocess can spend the
    # remaining budget. The managed bridge rechecks the path before reading it.
    try:
        plan = _cursor_ask(
            "frozen_hook_script",
            context,
            script=str(argv[0]),
            args=list(argv[1:]),
            timeout_seconds=deadline - time.monotonic(),
        )
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return 3
    if plan.get("accepted") is not True:
        return 3

    def unavailable() -> int:
        key = plan.get("unavailable")
        output, code = CURSOR_FROZEN.get(key if isinstance(key, str) else "", CURSOR_FROZEN["deny"])
        sys.stdout.write(output)
        return code

    # Previous runtimes omit the launch plan. Never execute commands supplied
    # by a resident that disagree with the packaged native protocol.
    if not _same_field(plan.get("transport", CURSOR_LAUNCH), CURSOR_LAUNCH) or not _same_field(
        plan.get("replies", CURSOR_REPLIES), CURSOR_REPLIES
    ):
        return unavailable()
    # The v1 table also describes older clients. Require the managed
    # command even when borrowing an executable for a synchronous call.
    feature, bridge, rejected = CURSOR_LAUNCH["frozen"][0]
    native = None
    if getattr(sys, "frozen", False):
        with suppress(OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            native = persistent_executable(feature, guard_home=context.guard_home, deadline_monotonic=deadline)
    try:
        if native is None:
            selected = runtime_for_call(feature, deadline_monotonic=deadline)
            if selected is None:
                return unavailable()
            native = selected[0].path
        # The loader sees the isolated environment. The bridge reads the
        # original variables as data when it stamps the hook.
        prefix = CURSOR_LAUNCH["prefix"]
        try:
            environment = _isolated_environment_with(("HOL_GUARD_DESKTOP", "HOL_GUARD_DESKTOP_HOOK_PROXY"))
            environment.update((prefix + name, value) for name, value in os.environ.items())
        except KeyError:
            # A variable disappeared during capture. Keep the event-specific reply.
            return unavailable()
        environment[CURSOR_LAUNCH["cwd"]] = os.getcwd()
        remaining = deadline - time.monotonic()
        budget_ms = int((remaining - CURSOR_LAUNCH["grace_ms"] / 1000) * 1_000)
        if budget_ms <= 0:
            return unavailable()
        environment[CURSOR_LAUNCH["budget"]] = str(budget_ms)
        completed = subprocess.run(
            [str(native), bridge, sys.executable, CURSOR_LAUNCH["client"], *argv],
            cwd=native.parent,
            env=environment,
            stdout=subprocess.PIPE,
            encoding="utf-8",
            timeout=remaining,
            check=False,
        )
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return unavailable()
    if completed.returncode == rejected and not completed.stdout:
        return completed.returncode
    route = CURSOR_REPLIES.get(str(completed.returncode))
    if route is None:
        return unavailable()
    try:
        response = json.loads(completed.stdout, object_pairs_hook=unique_json_object)
    except (ValueError, RecursionError):
        return unavailable()
    if not isinstance(response, dict) or projected_route(route, response, {"$empty": not response}) != "emit":
        return unavailable()
    sys.stdout.write(completed.stdout)
    return completed.returncode


__all__ = [
    "cursor_native_hook_state",
    "rebind_stale_cursor_hooks",
    "run_frozen_cursor_hook",
]
