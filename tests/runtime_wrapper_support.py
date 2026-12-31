"""Test-only wrappers over native runtime answers.

Guard's runtime reaches these answers through other routes; the wrappers stay
here so the tests that pin each answer's shape keep a stable entry point.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from codex_plugin_scanner.guard.models import GuardAction
from codex_plugin_scanner.guard.native_cli_runtime_support import cli_runtime_support as _native_cli_support
from codex_plugin_scanner.guard.native_resident_decision import ResidentDecisionError
from codex_plugin_scanner.guard.runtime import restricted_workspace_grant_lookup as lookup
from codex_plugin_scanner.guard.runtime.mcp_protection import McpServerIdentity
from codex_plugin_scanner.guard.store import GuardStore


def native_local_cli_hook(
    store: GuardStore,
    *,
    command: str,
    cwd: Path,
    home_dir: Path | None,
    current_action: GuardAction,
    grant_allowed: bool,
    reason_code: str | None = None,
    path: str | None = None,
) -> GuardAction | None:
    """Return the resident's action, or ``None`` without a bound answer; a store failure raises.

    A grant that only widens the sandbox keeps the action here: callers that
    run the command contained ask ``local_cli_contained_grant`` instead.
    """

    reply = lookup.local_cli_contained_grant(
        store,
        command=command,
        cwd=cwd,
        home_dir=home_dir,
        current_action=current_action,
        grant_allowed=grant_allowed,
        reason_code=reason_code,
        path=path,
    )
    if reply is None:
        return None
    if reply[0] == lookup.ALLOW_CONTAINED_WITH_GRANT:
        return current_action
    return cast(GuardAction, reply[0])


def local_cli_grant_action(
    *,
    store: GuardStore,
    command: str | None,
    cwd: Path,
    home_dir: Path | None,
    current_action: GuardAction,
    grant_allowed: bool,
    reason_code: str | None = None,
    path: str | None = None,
) -> GuardAction:
    """Record the CLI the command launches and refine the action with its grant.

    The resident decides the refined action. No bound answer is a resident
    outage: this raises ``ResidentDecisionError`` and the hook answers with
    the host outage response, as the direct hook path does, instead of an
    action picked here.
    """

    if command is None:
        return current_action
    action = native_local_cli_hook(
        store,
        command=command,
        cwd=cwd,
        home_dir=home_dir,
        current_action=current_action,
        grant_allowed=grant_allowed,
        reason_code=reason_code,
        path=path,
    )
    if action is None:
        raise ResidentDecisionError("native_local_cli_hook_unavailable")
    return action


@dataclass(frozen=True, slots=True)
class _CopilotMcpRuntimeServer:
    server_name: str
    source_scope: str
    config_path: str
    server_config: object


def _copilot_identity_dto(value: dict[str, Any]) -> McpServerIdentity:
    fields: dict[str, Any] = dict(value)
    fields["env_keys"] = tuple(fields["env_keys"])
    return McpServerIdentity(**fields)


def _copilot_runtime_server_identity(
    server: _CopilotMcpRuntimeServer,
    *,
    launch_cwd: Path,
) -> tuple[McpServerIdentity, dict[str, object], str]:
    environment = server.server_config.get("env") if isinstance(server.server_config, Mapping) else None
    result = _native_cli_support(
        "server_identity",
        {
            "server": {
                "server_name": server.server_name,
                "source_scope": server.source_scope,
                "config_path": server.config_path,
                "server_config": server.server_config,
                "environment_keys": list(environment) if isinstance(environment, Mapping) else [],
            },
            "launch_cwd": str(launch_cwd),
            "environment": dict(os.environ),
        },
    )
    identity = result["server_identity"]
    server_identity = _copilot_identity_dto(identity)
    return server_identity, result["fingerprint"], result["transport"]
