"""Test-side owner fields for the native harness install, uninstall and inventory operations.

The product callers pass the owner fields explicitly (see ``cli/native_managed_install.py``); a test that
installs one harness whole does the same through these functions.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from codex_plugin_scanner.guard import native_harness_install_ops as _install_ops
from codex_plugin_scanner.guard import native_harness_ops as _ops
from codex_plugin_scanner.guard.diagnostics_bridge import shell_command
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.inventory_contract import (
    GuardAgentInventorySnapshot,
    inventory_snapshot_from_detection,
)
from codex_plugin_scanner.guard.native_harness_client import canonical_harness, run_op
from codex_plugin_scanner.guard.native_owned import owner_request

if TYPE_CHECKING:
    from pathlib import Path

    from codex_plugin_scanner.guard.codex_hook_manifest import CodexHookManifestSpec


def claude_argv(which: str, context: HarnessContext) -> tuple[str, ...]:
    return tuple(str(part) for part in run_op("claude-code", "argv", context, which=which)["argv"])


def claude_hook_command(context: HarnessContext) -> str:
    return shell_command(claude_argv("hook", context))


def codex_generation_sources(spec: CodexHookManifestSpec) -> tuple[Path, ...]:
    """Return the package files copied into simulated Codex installations."""
    # The bridge executable stays at its configured path across these layouts,
    # including when the receipt validator is bound to that same executable.
    bridge_paths = {path for role, path in spec.packaged_file_paths if role == "bridge"}
    return tuple(path for role, path in spec.packaged_file_paths if role != "bridge" and path not in bridge_paths)


def _owner(harness: str, context: HarnessContext, op: str) -> dict[str, object]:
    return owner_request(context.guard_home, actor=f"adapter.{canonical_harness(harness)}.{op}")


def install(harness: str, context: HarnessContext, *, surface: str | None = None) -> dict[str, object]:
    return _install_ops.install(harness, context, owner=_owner(harness, context, "adapter_install"), surface=surface)


def prepare_install(harness: str, context: HarnessContext, *, surface: str | None = None) -> object:
    return _install_ops.prepare_install(harness, context, surface=surface)


def uninstall(harness: str, context: HarnessContext, *, surface: str | None = None) -> dict[str, object]:
    return _install_ops.uninstall(
        harness, context, owner=_owner(harness, context, "adapter_uninstall"), surface=surface
    )


def inventory_snapshot(
    harness: str,
    context: HarnessContext,
    *,
    generated_at: str,
    cisco_mcp_scan: str = "off",
    cisco_skill_scan: str = "off",
    cisco_timeout_seconds: float | None = None,
) -> GuardAgentInventorySnapshot:
    """A normalized inventory snapshot built from ``harness``'s detection."""
    from codex_plugin_scanner.guard.inventory_cisco import run_cisco_inventory_scans
    from codex_plugin_scanner.guard.native_context import bound_context_digest_home

    name = canonical_harness(harness)
    detection = _ops.detect(name, context)
    cisco_runs = run_cisco_inventory_scans(
        harness=name,
        context=context,
        detection=detection,
        mcp_mode=cisco_mcp_scan,
        skill_mode=cisco_skill_scan,
        timeout_seconds=cisco_timeout_seconds,
    )
    # Redaction asks the resident of this context's home.
    with bound_context_digest_home(getattr(context, "guard_home", None)):
        return inventory_snapshot_from_detection(
            detection,
            generated_at=generated_at,
            home_dir=context.home_dir,
            workspace_dir=context.workspace_dir,
            cisco_runs=cisco_runs,
        )
