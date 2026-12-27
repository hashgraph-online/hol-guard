"""Inventory-local selection for config-only MCP surface claims."""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .native_context import _BOUND_GUARD_HOME  # pyright: ignore[reportPrivateUsage]

if TYPE_CHECKING:
    from ..trust_mcp_scoring import McpSurfaceFacts


@dataclass
class _Selection:
    home: Path
    available: bool | None = None
    active: bool = True


_SELECTION: ContextVar[_Selection | None] = ContextVar("aibom_mcp_surface_selection", default=None)


@contextmanager
def mcp_surface_claims_scope(home: Path | None) -> Iterator[None]:
    """Create one lazy selection for an explicitly bound inventory collection."""
    inherited = _SELECTION.get()
    if inherited is not None and inherited.active and inherited.home == home:
        yield
        return
    selected = _Selection(home) if isinstance(home, Path) else None
    token = _SELECTION.set(selected)
    try:
        yield
    finally:
        if selected is not None:
            selected.active = False
        _SELECTION.reset(token)


def mcp_surface_claims_home() -> Path | None:
    """Return the serving-verified home only in the current matching inventory scope."""
    selection = _SELECTION.get()
    if selection is None or not selection.active or _BOUND_GUARD_HOME.get() != selection.home:
        return None
    if selection.available is None:
        selection.available = _probe(selection.home)
    return selection.home if selection.available else None


def _probe(home: Path) -> bool:
    # Keep process and resident capability discovery out of module initialization.
    from .aibom_mcp_surface_capability import launcher_supports_mcp_surface_claims, supports_mcp_surface_claims
    from .native_resident_health import native_resident_health
    from .native_runtime import native_runtime_status

    deadline = time.monotonic() + 2.0
    try:
        status = native_runtime_status(deadline_monotonic=deadline)
        if not launcher_supports_mcp_surface_claims(status):
            return False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        health = native_resident_health(guard_home=home, timeout_seconds=remaining)
        return supports_mcp_surface_claims(status, health)
    except (OSError, RuntimeError, ValueError):
        return False


# Must match the dedicated aibom-mcp-surface-trust-claims-v1 arm.
_MAX_SURFACE_LABEL_BYTES = 512
_SURFACE_SCHEMA = "guard.aibom-mcp-surface-claims-result.v1"


def bounded_mcp_surface_label(label: str) -> bool:
    try:
        return len(label.encode("utf-8")) <= _MAX_SURFACE_LABEL_BYTES
    except UnicodeEncodeError:
        return False


def native_mcp_surface_claims(
    surface: McpSurfaceFacts,
    *,
    captured_at: str,
    cisco_layers: list[dict[str, object]],
    security: dict[str, object] | None,
    guard_home: Path,
    send: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    from .native_runner_authority import NativeRunnerAuthorityError

    answer = send(
        "aibom_mcp_surface_trust_claims",
        {"captured_at": captured_at, "surface": surface.to_wire(), "cisco_layers": cisco_layers, "security": security},
        guard_home=guard_home,
    )
    resolution = answer.get("resolution")
    metadata = resolution.get("metadata") if isinstance(resolution, dict) else None
    if (
        set(answer) != {"schema", "layers", "local_security", "resolution"}
        or answer.get("schema") != _SURFACE_SCHEMA
        or not isinstance(metadata, dict)
        or metadata.get("trustDomain") != "mcp"
        or not isinstance(answer.get("layers"), list)
    ):
        raise NativeRunnerAuthorityError("native_runner_authority_result_invalid")
    return answer
