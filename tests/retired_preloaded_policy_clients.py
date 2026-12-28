"""Historical preloaded policy clients retained only for transport regressions.

The production publisher uses the workspace-bound native request. These
old callers exercise the same live request/response implementation without
putting a retired entry point back into the installed package.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import cast

from codex_plugin_scanner.guard import native_policy_effective as client
from codex_plugin_scanner.guard.config import GuardConfig
from codex_plugin_scanner.guard.native_policy_effective import PublicationSettings
from codex_plugin_scanner.guard.native_policy_snapshot_constants import NativePolicySnapshotError


def compose_effective_native_policies(
    configs: tuple[GuardConfig | Mapping[str, object], ...],
    *,
    observed: Mapping[str, object] | None = None,
    deadline_monotonic: float | None = None,
) -> dict[str, object]:
    """Compile home, workspace and managed configs into one native policy.

    The result carries the derived ``mode`` and the strictest per-harness
    postures beside the snapshot fields; neither reaches the Rust digest.
    ``observed`` carries the operator's stored MCP choices, which the composer
    lays over the configured policy without loosening a configured restriction.
    """

    if not configs:
        raise NativePolicySnapshotError("native_policy_snapshot_policy_invalid")
    mappings = sum(isinstance(config, Mapping) for config in configs)
    if 0 < mappings < len(configs):
        # One request-wide derivation mode: a mixed tuple would silently drop
        # the loaded configs' risk floors, so refuse it.
        raise NativePolicySnapshotError("native_policy_snapshot_policy_invalid")
    return cast(
        "dict[str, object]",
        client._call(
            "compose",
            configs,
            guard_config=mappings == 0,
            observed=observed,
            deadline_monotonic=deadline_monotonic,
        )["policy"],
    )


def compose_native_publication(
    configs: tuple[GuardConfig, ...],
    *,
    observed: Mapping[str, object] | None = None,
    deadline_monotonic: float | None = None,
    guard_home: Path | None = None,
) -> tuple[dict[str, object], str | None, dict[str, object]]:
    """Compose loaded configs and derive the direct-lane views beside them.

    Returns the composed policy, the blocked-request mode every config agrees
    on, and the MCP relay harness views every config agrees on. Rust derives
    all three from the same request.
    """

    policy, blocked_mode, harnesses, _settings = _compose_publication(
        configs,
        observed=observed,
        deadline_monotonic=deadline_monotonic,
        guard_home=guard_home,
    )
    return policy, blocked_mode, harnesses


def _compose_publication(
    configs: tuple[GuardConfig, ...],
    *,
    observed: Mapping[str, object] | None,
    deadline_monotonic: float | None,
    guard_home: Path | None,
) -> tuple[dict[str, object], str | None, dict[str, object], PublicationSettings | None]:
    if not configs or any(isinstance(config, Mapping) for config in configs):
        raise NativePolicySnapshotError("native_policy_snapshot_policy_invalid")
    response = client._call(
        "publish",
        configs,
        guard_config=True,
        observed=observed,
        deadline_monotonic=deadline_monotonic,
        guard_home=guard_home,
    )
    return client._decode_publication(response)
