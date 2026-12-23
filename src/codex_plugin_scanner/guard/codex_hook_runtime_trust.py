"""Frozen artifact facts for the authenticated native Codex observer."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .native_daemon_peer import DaemonArtifactBinding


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
