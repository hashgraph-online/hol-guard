"""Confirm hook removal on a terminal when the approval gate is disabled."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

from .approval_gate import ApprovalGateError, public_config

_NATIVE_COMMAND = "hook-removal-presence"
_NATIVE_FEATURE = "native-hook-removal-presence-v1"
_NATIVE_PLAN_FEATURE = "native-hook-removal-presence-plan-v1"
_MAX_NATIVE_PLAN_BYTES = 8 * 1024
# Exit codes from the one-shot Rust prompt. Only an explicit zero confirms.
_INTERACTIVE_REQUIRED = 3
_DECLINED = 4
_MISMATCH = 5


def removal_gate_enabled(authority_home: Path) -> bool:
    return bool(public_config(authority_home).enabled)


def require_typed_presence(
    *,
    affected: str | Callable[[], str],
    plan: dict[str, object] | None = None,
) -> None:
    """Require the confirmation phrase on an interactive terminal, else raise."""

    try:
        outcome = _native_presence(affected, plan)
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


def _affected_label(affected: str | Callable[[], str]) -> str:
    return affected() if callable(affected) else affected


def _native_presence(affected: str | Callable[[], str], plan: dict[str, object] | None) -> int | None:
    from .native_runtime import _isolated_environment, native_runtime_status

    try:
        runtime = native_runtime_status()
    except (OSError, RuntimeError, ValueError):
        return None
    # A development override cannot attest to presence on the user's behalf.
    if (
        not runtime.available
        or not runtime.compatible
        or runtime.manifest is None
        or runtime.identity is None
        or runtime.capabilities is None
        or _NATIVE_FEATURE not in runtime.capabilities.features
    ):
        return None
    executable = runtime.identity.path
    args = None
    if plan is not None and _NATIVE_PLAN_FEATURE in runtime.capabilities.features:
        encoded = json.dumps(plan, separators=(",", ":"))
        if len(encoded) <= _MAX_NATIVE_PLAN_BYTES:
            args = ["--plan", encoded]
    if args is None:
        args = [_affected_label(affected)]
    try:
        sys.stdout.flush()
        sys.stderr.flush()
        # Keep all three terminal streams and the foreground process group.
        completed = subprocess.run(
            [str(executable), _NATIVE_COMMAND, *args],
            cwd=executable.parent,
            env=_isolated_environment(),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return _DECLINED
    return completed.returncode


__all__ = ["removal_gate_enabled", "require_typed_presence"]
