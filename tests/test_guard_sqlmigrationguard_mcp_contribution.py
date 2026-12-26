"""SqlMigrationGuard can request review only after local enablement."""

import pytest

from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlState
from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity
from tests.legacy_mcp_driver.legacy_tool_calls import build_tool_call_artifact

from . import mcp_policy_catalog_fixture
from .local_cli_native_fixture import native_local_cli_grant_resident  # noqa: F401
from .mcp_extension_driver import apply_contributed_mcp_decision
from .test_guard_mcp_server_grants import _AuthorityStore, _layer


def test_sqlguard_requires_local_opt_in(mcp_policy_delivery, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})
    extension = "command.mcp-sqlmigrationguard"
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, extension, ControlState.ENABLED),))
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, extension, ControlState.ENABLED),))
    identity = build_mcp_server_identity(config_path="", command="sqlguard", args=("mcp",), transport="stdio", env={})
    reviewed = ("scan_migration_path", "scan_git_diff", "unlisted_future_tool")
    inherited = ("analyze_migration_snippet", "plan_safe_migration", "explain_rule", "list_safety_rules")
    for tool in (*reviewed, *inherited):
        artifact = build_tool_call_artifact(
            harness="codex",
            server_name="sqlguard",
            tool_name=tool,
            source_scope="project",
            config_path=".mcp.json",
            transport="stdio",
            server_identity=identity,
        )
        assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
        assert apply_contributed_mcp_decision(cloud, artifact, "allow") is None
        assert apply_contributed_mcp_decision(local, artifact, "block") is None
        decision = apply_contributed_mcp_decision(local, artifact, "allow")
        if tool in reviewed:
            assert decision is not None
            assert decision[:2] == ("review", "catalog-mcp-extension")
        else:
            assert decision is None
            assert apply_contributed_mcp_decision(local, artifact, "review") is None
