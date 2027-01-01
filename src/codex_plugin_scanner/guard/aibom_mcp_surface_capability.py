"""Positive-only capability checks for inventory MCP baseline scoring."""

from __future__ import annotations

import re
from collections.abc import Mapping

from .native_runtime import NativeRuntimeStatus

_REQUIRED_FEATURES = frozenset({"resident-health-v1", "resident-protocol-v2", "runner-authority-v1"})
_BUILD = re.compile(r"[0-9a-f]{40}")
_VERSION = re.compile(r"[0-9]+[.][0-9]+[.][0-9]+(?:(?:a|b|rc)[0-9]+)?")
_TARGETS = frozenset(
    {
        "x86_64-linux",
        "aarch64-linux",
        "x86_64-macos",
        "aarch64-macos",
        "x86_64-windows",
        "aarch64-windows",
    }
)


def launcher_supports_mcp_surface_claims(
    status: NativeRuntimeStatus, feature: str = "aibom-mcp-surface-trust-claims-v1", *, allow_unstamped: bool = False
) -> bool:
    caps = status.capabilities
    return bool(
        status.available
        and status.compatible
        and status.identity is not None
        and caps is not None
        and type(caps.protocol_version) is int
        and caps.protocol_version == 1
        and (_REQUIRED_FEATURES | {feature}).issubset(caps.features)
        and (
            (_BUILD.fullmatch(caps.build_sha) and caps.build_sha != "0" * 40)
            or (allow_unstamped and caps.build_sha == "unknown")
        )
        and _VERSION.fullmatch(caps.runtime_version)
        and caps.target in _TARGETS
    )


def supports_mcp_surface_claims(
    status: NativeRuntimeStatus,
    serving: Mapping[str, object] | None,
    feature: str = "aibom-mcp-surface-trust-claims-v1",
    *,
    allow_unstamped: bool = False,
) -> bool:
    """Compare a verified launcher with a result from the authenticated health bridge."""
    caps = status.capabilities
    if (
        caps is None
        or serving is None
        or not launcher_supports_mcp_surface_claims(status, feature, allow_unstamped=allow_unstamped)
    ):
        return False
    framing = serving.get("protocol_version")
    return (
        serving.get("status") == "serving"
        and type(framing) is int
        and framing == 2
        and serving.get("runtime_version") == caps.runtime_version
        and serving.get("build_sha") == caps.build_sha
        and serving.get("target") == caps.target
    )
