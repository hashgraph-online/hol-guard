"""Confirm hook removal on a terminal when the approval gate is disabled."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TextIO

from .approval_gate import ApprovalGateError, public_config

CONFIRMATION_PHRASE = "remove guard hooks"
_NATIVE_COMMAND = "hook-removal-presence"
_NATIVE_FEATURE = "native-hook-removal-presence-v1"
# Exit codes from the one-shot Rust prompt. Only an explicit zero confirms.
_INTERACTIVE_REQUIRED = 3
_DECLINED = 4
_MISMATCH = 5
_NO_GATE_NOTICE = (
    "No local approval gate is configured, so Guard cannot ask for a password or authenticator code. "
    "Enable one in `hol-guard dashboard` under Settings > Approval gate to protect this action."
)


def removal_gate_enabled(authority_home: Path) -> bool:
    return bool(public_config(authority_home).enabled)


def require_typed_presence(
    *,
    affected: str,
    isatty: Callable[[], bool] | None = None,
    read_line: Callable[[str], str] | None = None,
    error_stream: TextIO | None = None,
) -> None:
    """Require the confirmation phrase on an interactive terminal, else raise."""

    outcome = None
    if isatty is None and read_line is None and error_stream is None:
        try:
            outcome = _native_presence(affected)
        except KeyboardInterrupt:
            outcome = _DECLINED
    if outcome is None:
        outcome = _legacy_presence(
            affected,
            isatty if isatty is not None else sys.stdin.isatty,
            read_line if read_line is not None else input,
            error_stream or sys.stderr,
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


def _native_presence(affected: str) -> int | None:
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
    try:
        sys.stdout.flush()
        sys.stderr.flush()
        # Keep all three terminal streams and the foreground process group.
        completed = subprocess.run(
            [str(executable), _NATIVE_COMMAND, affected],
            cwd=executable.parent,
            env=_isolated_environment(),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return _DECLINED
    return completed.returncode


def _legacy_presence(
    affected: str, isatty: Callable[[], bool], read_line: Callable[[str], str], stream: TextIO
) -> int:
    if not isatty():
        return _INTERACTIVE_REQUIRED
    print(_NO_GATE_NOTICE, file=stream)
    print(f"This will remove Guard hooks from: {affected}", file=stream)
    prompt = f'Type "{CONFIRMATION_PHRASE}" to continue: '
    try:
        typed = read_line(prompt)
    except (EOFError, KeyboardInterrupt):
        return _DECLINED
    return 0 if typed.strip().lower() == CONFIRMATION_PHRASE else _MISMATCH


__all__ = ["CONFIRMATION_PHRASE", "removal_gate_enabled", "require_typed_presence"]
