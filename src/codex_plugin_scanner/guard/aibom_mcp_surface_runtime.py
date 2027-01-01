"""Inventory-local selection for config-only MCP surface claims."""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..trust_mcp_scoring import McpManifestFacts, McpSurfaceFacts
from .native_context import _BOUND_GUARD_HOME  # pyright: ignore[reportPrivateUsage]


@dataclass
class _Selection:
    home: Path
    available: bool | None = None
    active: bool = True
    manifest_available: bool | None = None
    manifest_probe_failures: int = 0
    manifest_retry_at: float = 0.0


_MAX_MANIFEST_PROBE_FAILURES = 3
_MANIFEST_PROBE_BACKOFF_SECONDS = 2.0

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


def mcp_manifest_claims_home() -> Path | None:
    selection = _SELECTION.get()
    if selection is None or not selection.active or _BOUND_GUARD_HOME.get() != selection.home:
        return None
    if selection.manifest_available is None:
        from .native_runner_authority import NativeRunnerAuthorityError

        if (
            selection.manifest_probe_failures >= _MAX_MANIFEST_PROBE_FAILURES
            or time.monotonic() < selection.manifest_retry_at
        ):
            raise NativeRunnerAuthorityError("native_mcp_manifest_selection_unavailable")
        try:
            selection.manifest_available = _probe_manifest(selection.home)
        except NativeRunnerAuthorityError:
            # Bound consecutive failures without retrying each artifact or
            # permanently disabling a resident that recovers shortly.
            selection.manifest_probe_failures += 1
            selection.manifest_retry_at = time.monotonic() + _MANIFEST_PROBE_BACKOFF_SECONDS
            raise
    return selection.home if selection.manifest_available else None


def _probe_manifest(home: Path) -> bool:
    """Use legacy only for a positively witnessed prior or hostless runtime."""
    from .aibom_mcp_surface_capability import (
        launcher_supports_mcp_surface_claims,
        supports_mcp_surface_claims,
    )
    from .native_resident_health import native_resident_health
    from .native_runner_authority import (
        NativeRunnerAuthorityError,
        native_runner_authority,
    )
    from .native_runtime import _resolved_candidate_path, native_runtime_status
    from .native_runtime_absence import native_runtime_hostless

    feature = "aibom-mcp-manifest-trust-claims-v1"
    try:
        hostless = native_runtime_hostless()
        status = native_runtime_status(deadline_monotonic=time.monotonic() + 20.0)
        if status.available and status.compatible and status.identity is not None and status.capabilities is not None:
            explicit = False
            if status.mode == "force":
                override = os.environ.get("HOL_GUARD_NATIVE_BINARY")
                if override:
                    candidate = Path(override).expanduser()
                    if not candidate.is_absolute() or _resolved_candidate_path(candidate) != status.identity.path:
                        raise NativeRunnerAuthorityError("native_mcp_manifest_selection_unavailable")
                    explicit = True
            if feature not in status.capabilities.features:
                return False
            # Only a positively selected unbundled developer binary can have
            # the literal unknown build stamp. It must still pass both the
            # launcher capability checks and authenticated resident health.
            allow_unstamped = explicit and status.manifest is None
            if launcher_supports_mcp_surface_claims(status, feature, allow_unstamped=allow_unstamped):
                health = native_resident_health(guard_home=home, timeout_seconds=2.0)
                if health is None:
                    # Health is diagnostic and never starts a cold resident.
                    # The same passive claim operation that inventory already
                    # uses can provision it without any domain or scanner data.
                    # A failed/mismatched resident still cannot choose legacy.
                    empty = native_runner_authority(
                        "aibom_trust_claims",
                        {
                            "captured_at": "2000-01-01T00:00:00Z",
                            "domain": None,
                            "cisco_layers": [],
                            "security": None,
                        },
                        guard_home=home,
                    )
                    if empty != {
                        "resolution": None,
                        "layers": [],
                        "local_security": None,
                    }:
                        raise NativeRunnerAuthorityError("native_mcp_manifest_selection_unavailable")
                    health = native_resident_health(guard_home=home, timeout_seconds=2.0)
                if supports_mcp_surface_claims(status, health, feature, allow_unstamped=allow_unstamped):
                    return True
        elif (
            not status.available
            and status.identity is None
            and status.mode != "force"
            and hostless
            and native_runtime_hostless()
        ):
            return False
    except (OSError, RuntimeError, ValueError) as exc:
        raise NativeRunnerAuthorityError("native_mcp_manifest_selection_unavailable") from exc
    raise NativeRunnerAuthorityError("native_mcp_manifest_selection_unavailable")


def _probe(home: Path, *, feature: str = "aibom-mcp-surface-trust-claims-v1") -> bool:
    # Keep process and resident capability discovery out of module initialization.
    from .aibom_mcp_surface_capability import (
        launcher_supports_mcp_surface_claims,
        supports_mcp_surface_claims,
    )
    from .native_resident_health import native_resident_health
    from .native_runtime import native_runtime_status

    deadline = time.monotonic() + 2.0
    try:
        status = native_runtime_status(deadline_monotonic=deadline)
        if not launcher_supports_mcp_surface_claims(status, feature):
            return False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        health = native_resident_health(guard_home=home, timeout_seconds=remaining)
        return supports_mcp_surface_claims(status, health, feature)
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
    surface: McpSurfaceFacts | McpManifestFacts,
    *,
    captured_at: str,
    cisco_layers: list[dict[str, object]],
    security: dict[str, object] | None,
    guard_home: Path,
    send: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    from .native_runner_authority import NativeRunnerAuthorityError

    manifest = isinstance(surface, McpManifestFacts)
    kind = "manifest" if manifest else "surface"
    schema = "guard.aibom-mcp-manifest-claims-result.v1" if manifest else _SURFACE_SCHEMA
    transport: dict[str, Any] = {"guard_home": guard_home}
    if manifest:
        transport["extra_features"] = ("aibom-mcp-manifest-trust-claims-v1",)
    answer = send(
        f"aibom_mcp_{kind}_trust_claims",
        {
            "captured_at": captured_at,
            kind: surface.to_wire(),
            "cisco_layers": cisco_layers,
            "security": security,
        },
        **transport,
    )
    resolution = answer.get("resolution")
    metadata = resolution.get("metadata") if isinstance(resolution, dict) else None
    if (
        set(answer) != {"schema", "layers", "local_security", "resolution"}
        or answer.get("schema") != schema
        or not isinstance(metadata, dict)
        or metadata.get("trustDomain") != "mcp"
        or not isinstance(answer.get("layers"), list)
    ):
        raise NativeRunnerAuthorityError("native_runner_authority_result_invalid")
    return answer
