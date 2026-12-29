"""Historical connector copy and configured-identity oracles for native runtime tests.

Neither function belongs to the installed Python runtime. Native hook, relay and
discovery tests compare against these independent predecessor algorithms.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from hashlib import sha256
from pathlib import Path

from codex_plugin_scanner.guard.runtime.mcp_connection_identity import McpConnectionIdentity

SAFE_ALTERNATIVE_GUIDANCE = (
    "This action remains blocked. Continue with a safe, permitted alternative that respects "
    "the same protection. Do not retry an equivalent command, bypass Guard, or seek permission "
    "to run it. If no safe alternative can complete the task, explain the limitation."
)

_APPROVAL_WAIT = (
    "It is waiting for the user's approval in the HOL Guard inbox (`hol-guard approvals`). "
    "Do not retry it until it is approved; continue with other work meanwhile."
)

# A connector setup review of an MCP server: one decision for the server, not an approval of this action.
_CONNECTOR_SETUP_WAIT = (
    "Setting it up is a one-time decision for the user in the HOL Guard inbox (`hol-guard approvals`), "
    "not an approval of this action. Do not retry it, in this or another spelling, until it is set up; "
    "continue with other work meanwhile."
)
# A local CLI or script Guard has not been set up for is an ordinary review: the user's Allow once or
# Always allow in the inbox is what lets the agent's retry run (`docs/guard/approval-invariant.md`).
_CONNECTOR_APPROVAL_WAIT = _APPROVAL_WAIT
_CONNECTOR_SURFACE_LABELS = {"cli": "local CLI", "package-scripts": "package script", "mcp": "MCP server"}
# Connector surfaces whose setup review is an ordinary approvable review.
LOCAL_CONNECTOR_SURFACES = frozenset({"cli", "package-scripts"})
CONNECTOR_SETUP_REASON_PREFIX = "HOL Guard has not been set up for `"


def connector_setup_reason(
    name: str, surface: str, *, ask: bool, permitted: Sequence[str] = (), approvable: bool = True
) -> str:
    """Agent text for a review held only because Guard was never set up for the connector.

    A local CLI or script whose review ``approvable`` (the inbox row's Allow once or
    Always allow can let the retry run) says so in either mode, and the caller adds
    the link. Otherwise, and for an MCP server, the default mode adds the computed
    redirect (``permitted``: alternatives this device already allows; none are named
    when there are none) and ``SAFE_ALTERNATIVE_GUIDANCE``, with no link or request to
    ask the user; ``ask`` mode says it waits in the inbox, and the caller adds the link.
    Mirrored byte-for-byte by `blocked_request_mode::connector_setup_reason` in Rust.
    """
    label = _CONNECTOR_SURFACE_LABELS.get(surface, surface)
    reason = f"{CONNECTOR_SETUP_REASON_PREFIX}{name}` ({label}) on this device."
    if approvable and surface in LOCAL_CONNECTOR_SURFACES:
        return f"{reason} {_CONNECTOR_APPROVAL_WAIT}"
    if ask:
        return f"{reason} {_CONNECTOR_SETUP_WAIT}"
    names = ", ".join(f"`{item}`" for item in permitted if item)
    redirect = f"Permitted on this device: {names}." if names else ""
    return " ".join(part for part in (reason, redirect, SAFE_ALTERNATIVE_GUIDANCE) if part)


def build_mcp_connection_identity(
    *,
    host: str,
    source_scope: str,
    config_path: str,
    server_name: str,
    server_identity_hash: str,
) -> McpConnectionIdentity:
    """Bind a configured connection without publishing a private config path.

    This identity establishes the host/configuration boundary, not a verified
    provider account. Account resolution must be bound separately before a
    provider action can receive a grant.
    """

    configuration_hash = sha256(config_path.encode("utf-8")).hexdigest()
    payload = {
        "version": 1,
        "host": host,
        "source_scope": source_scope,
        "configuration_hash": configuration_hash,
        "server_name": server_name,
        "server_identity_hash": server_identity_hash,
    }
    digest = sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    return McpConnectionIdentity(host, source_scope, configuration_hash, server_identity_hash, digest)


def assert_native_configured_identity_matches_oracle(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.mcp_discovery_client import discover_harness_mcp_servers
    from codex_plugin_scanner.guard.models import GuardArtifact, HarnessDetection

    artifacts = tuple(
        GuardArtifact(
            artifact_id=f"codex:mcp:{scope}:echo",
            name="echo",
            harness="codex",
            artifact_type="mcp_server",
            source_scope=scope,
            config_path=str(tmp_path / scope / "config.toml"),
            command="npx",
            args=("-y", "@example/synthetic-mcp"),
            transport="stdio",
        )
        for scope in ("global", "project")
    )
    detection = HarnessDetection(
        harness="codex",
        installed=True,
        command_available=True,
        config_paths=tuple(artifact.config_path for artifact in artifacts),
        artifacts=artifacts,
    )
    servers = discover_harness_mcp_servers(home_dir=tmp_path, guard_home=tmp_path, detections=(detection,))
    assert len(servers) == len(artifacts)
    by_scope = {artifact.source_scope: artifact for artifact in artifacts}
    for server in servers:
        connection = server.connection_identity
        assert connection is not None
        artifact = by_scope.pop(connection.source_scope)
        expected = build_mcp_connection_identity(
            host=artifact.harness,
            source_scope=artifact.source_scope,
            config_path=artifact.config_path,
            server_name=artifact.name,
            server_identity_hash=server.server_identity.identity_hash,
        )
        assert connection == expected
        assert server.identity.identity_hash == expected.identity_hash
    assert not by_scope
