"""Call the runtime's managed launcher refresh at daemon startup."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from .cli.native_managed_install import ask_managed
from .harness_context import HarnessContext


@dataclass(frozen=True, slots=True)
class ShimRefreshResult:
    refreshed: tuple[str, ...]
    unchanged: tuple[str, ...]
    errors: tuple[str, ...]


def refresh_stale_harness_shims(
    *,
    home_dir: Path,
    guard_home: Path,
    managed_installs: list[Mapping[str, object]] | None = None,
) -> ShimRefreshResult:
    """Regenerate enrolled launchers and keep their existing workspace bindings."""

    if not (guard_home / "bin").is_dir():
        return ShimRefreshResult(refreshed=(), unchanged=(), errors=())
    context = HarnessContext(home_dir=home_dir, workspace_dir=None, guard_home=guard_home)
    workspaces = {
        harness: workspace
        for install in managed_installs or ()
        if isinstance(harness := install.get("harness"), str)
        and isinstance(workspace := install.get("workspace"), str)
    }
    try:
        result = ask_managed("shim_refresh", context, [], actor="harness-shim.install", workspaces=workspaces)
        return ShimRefreshResult(
            refreshed=tuple(result["refreshed"]),
            unchanged=tuple(result["unchanged"]),
            errors=tuple(result["errors"]),
        )
    except (OSError, RuntimeError, TypeError, ValueError, KeyError) as error:
        return ShimRefreshResult(refreshed=(), unchanged=(), errors=(str(error),))


__all__ = ["ShimRefreshResult", "refresh_stale_harness_shims"]
