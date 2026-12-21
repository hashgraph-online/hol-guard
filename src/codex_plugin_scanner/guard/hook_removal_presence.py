"""Confirm hook removal on a terminal when the approval gate is disabled."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING

from .approval_gate import ApprovalGateError, public_config

if TYPE_CHECKING:
    from .native_runtime_values import NativeRuntimeStatus

_NATIVE_COMMAND = "hook-removal-presence"
_NATIVE_PLAN_FEATURE = "native-hook-removal-presence-plan-v1"
_NATIVE_SCOPE_FEATURE = "native-hook-removal-presence-scope-v1"
_MAX_INLINE_PLAN_BYTES = 8 * 1024
_SCOPE_TIMEOUT_SECONDS = 65.0
# Exit codes from the one-shot Rust prompt. Only an explicit zero confirms.
_INTERACTIVE_REQUIRED = 3
_DECLINED = 4
_MISMATCH = 5


def removal_gate_enabled(authority_home: Path) -> bool:
    return bool(public_config(authority_home).enabled)


def require_typed_presence(
    *,
    plan: dict[str, object],
) -> None:
    """Require the confirmation phrase on an interactive terminal, else raise."""

    try:
        outcome = _native_presence(plan)
    except KeyboardInterrupt:
        outcome = _DECLINED
    if outcome is None:
        if not sys.stdin or not sys.stdin.isatty():
            outcome = _INTERACTIVE_REQUIRED
        else:
            raise ApprovalGateError(
                "approval_gate_confirmation_declined",
                "Guard could not verify the native confirmation prompt. Repair the Guard installation and retry.",
            )
    if outcome == 0:
        return
    if outcome == _INTERACTIVE_REQUIRED:
        raise ApprovalGateError(
            "approval_gate_interactive_required",
            "Removing all Guard hooks needs an interactive terminal when no approval gate is configured. "
            "Run `hol-guard hooks remove --all` yourself, or enable the approval gate first.",
        )
    detail = "Confirmation phrase did not match." if outcome == _MISMATCH else "Removal was not confirmed."
    raise ApprovalGateError("approval_gate_confirmation_declined", detail)


def _native_presence(plan: dict[str, object]) -> int | None:
    from .native_runtime import _run_native_process, native_bundled_helper_status, native_runtime_status

    encoded = json.dumps(plan, separators=(",", ":"))
    large = len(encoded) > _MAX_INLINE_PLAN_BYTES
    try:
        executable = _presence_executable(native_runtime_status(), large=large)
        if executable is None:
            bundled = native_bundled_helper_status(deadline_monotonic=time.monotonic() + 5.0)
            executable = _presence_executable(bundled, large=large)
    except (OSError, RuntimeError, ValueError):
        return None
    if executable is None:
        return None
    try:
        if not large:
            return _prompt(executable, "--plan", encoded)
        if not sys.stdin or not sys.stdin.isatty():
            return _INTERACTIVE_REQUIRED
        # The scan has its own 60-second timeout. Leave room to return its fallback roster.
        scope = _run_native_process(
            executable,
            (_NATIVE_COMMAND, "--scope-stdin"),
            input_text=encoded,
            timeout_seconds=_SCOPE_TIMEOUT_SECONDS,
            output_limit=_MAX_INLINE_PLAN_BYTES,
        )
        if scope is None:
            return None
        return _prompt(executable, scope)
    except (OSError, subprocess.SubprocessError):
        return _DECLINED


def _presence_executable(runtime: NativeRuntimeStatus, *, large: bool) -> Path | None:
    # A development override cannot attest to presence on the user's behalf.
    if (
        runtime.available
        and runtime.compatible
        and runtime.manifest is not None
        and runtime.identity is not None
        and runtime.capabilities is not None
        and _NATIVE_PLAN_FEATURE in runtime.capabilities.features
        and (not large or _NATIVE_SCOPE_FEATURE in runtime.capabilities.features)
    ):
        return runtime.identity.path
    return None


def _prompt(executable: Path, *args: str) -> int:
    from .native_runtime import _isolated_environment

    sys.stdout.flush()
    sys.stderr.flush()
    # Keep all three terminal streams and the foreground process group.
    return subprocess.run(
        [str(executable), _NATIVE_COMMAND, *args],
        cwd=executable.parent,
        env=_isolated_environment(),
        check=False,
    ).returncode


__all__ = ["removal_gate_enabled", "require_typed_presence"]
