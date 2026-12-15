"""Runtime enforcement for authenticated managed Codex hook launchers.

The native runtime authenticates the private manifest and checks every launch
identity and contract. This module only names the facts the runtime cannot
see — its own path and the frozen executable — and carries the verified launch
context for inspection. The native bridge owns child execution.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from .codex_hook_file_integrity import (
    CodexHookIntegrityError,
    _native,
    active_hook_validation_deadline,
)
from .codex_hook_integrity import manifest_refusal
from .codex_hook_launch_runtime import (
    isolated_hook_environment,
    private_hook_runtime_cwd,
)
from .native_caller import frozen_contract_active, hook_python

if TYPE_CHECKING:
    from .native_daemon_peer import DaemonArtifactBinding

_LAUNCH_INVALID = "codex_hook_launch_invalid"


@dataclass(frozen=True, slots=True)
class TrustedCodexHookLaunch:
    """Authenticated launch facts without a child execution interface."""

    cwd: Path
    environment: Mapping[str, str]
    deadline_monotonic: float | None = None


def _checked(op: str, **fields: object) -> dict[str, object]:
    try:
        return _native(op, **fields)
    except CodexHookIntegrityError as exc:
        if exc.reason == _LAUNCH_INVALID:
            raise ValueError(exc.message) from exc
        if exc.message == exc.reason:
            # The runtime names a manifest refusal by its reason alone.
            raise manifest_refusal(exc.reason) from exc
        raise


def frozen_artifact_facts(artifact_binding: DaemonArtifactBinding | None) -> dict[str, object] | None:
    if artifact_binding is None:
        return None
    executable = str(artifact_binding.executable)
    return {
        "executable": executable,
        "artifact": {
            "executable": executable,
            "sha256": artifact_binding.executable_sha256,
            "package_version": artifact_binding.package_version,
        },
    }


def validate_codex_hook_launch(
    *,
    manifest_path: str | Path,
    state_path: str | Path,
    fallback_command: Sequence[str],
    start_command: Sequence[str],
    config_json: str,
    expected_artifact: DaemonArtifactBinding | None = None,
) -> TrustedCodexHookLaunch:
    """Have the native runtime authenticate one launch, then carry its context."""

    frozen = frozen_artifact_facts(expected_artifact)
    if frozen_contract_active():
        if frozen is None:
            frozen = {"executable": hook_python(), "artifact": None}
    elif frozen is not None:
        raise ValueError("A retained executable requires a frozen launch contract.")

    _checked(
        "launch",
        manifest_path=str(manifest_path),
        state_path=str(state_path),
        fallback_command=list(fallback_command),
        start_command=list(start_command),
        config_json=config_json,
        runtime_path=str(Path(__file__)),
        frozen=frozen,
    )
    return TrustedCodexHookLaunch(
        cwd=private_hook_runtime_cwd(Path(manifest_path)),
        environment=isolated_hook_environment(),
        deadline_monotonic=active_hook_validation_deadline(),
    )
