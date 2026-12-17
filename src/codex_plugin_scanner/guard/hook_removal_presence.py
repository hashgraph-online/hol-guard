"""Confirm hook removal on a terminal when the approval gate is disabled."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from .approval_gate import ApprovalGateError, public_config

_NATIVE_COMMAND = "hook-removal-presence"
_NATIVE_PLAN_FEATURE = "native-hook-removal-presence-plan-v1"
_NATIVE_PLAN_FILE_FEATURE = "native-hook-removal-presence-plan-file-v1"
_MAX_INLINE_PLAN_BYTES = 8 * 1024
_MAX_PLAN_FILE_BYTES = 1024 * 1024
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
    from .native_runtime import native_runtime_status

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
        or _NATIVE_PLAN_FEATURE not in runtime.capabilities.features
    ):
        return None
    executable = runtime.identity.path
    encoded = json.dumps(plan, separators=(",", ":")).encode("ascii")
    if len(encoded) > _MAX_PLAN_FILE_BYTES:
        return None
    try:
        sys.stdout.flush()
        sys.stderr.flush()
        if len(encoded) <= _MAX_INLINE_PLAN_BYTES:
            return _prompt(executable, "--plan", encoded.decode("ascii"))
        if _NATIVE_PLAN_FILE_FEATURE not in runtime.capabilities.features:
            return None
        with tempfile.TemporaryDirectory(prefix="hol-guard-removal-") as directory:
            path = Path(directory).absolute() / "plan.json"
            path.write_bytes(encoded)
            return _prompt(executable, "--plan-file", str(path))
    except (OSError, subprocess.SubprocessError):
        return _DECLINED


def _prompt(executable: Path, flag: str, payload: str) -> int:
    from .native_runtime import _isolated_environment

    # Keep all three terminal streams and the foreground process group.
    return subprocess.run(
        [str(executable), _NATIVE_COMMAND, flag, payload],
        cwd=executable.parent,
        env=_isolated_environment(),
        check=False,
    ).returncode


__all__ = ["removal_gate_enabled", "require_typed_presence"]
