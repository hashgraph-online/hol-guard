"""Mizan MCP server contribution checks."""

from __future__ import annotations

import json
from pathlib import Path

from codex_plugin_scanner.guard.mcp_tool_calls import build_tool_call_artifact
from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlState
from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity
from codex_plugin_scanner.guard.runtime.mcp_server_contribution import validate_mcp_contribution

from .mcp_contribution_client import mcp_tool_state
from .mcp_extension_driver import apply_contributed_mcp_decision
from .test_guard_mcp_server_grants import _AuthorityStore, _layer

_FILESYSTEM = Path(__file__).resolve().parents[1] / "contributions/mcp-servers/mcp.filesystem.json"


def test_mizan_contribution_is_external_opt_in_and_gates_decision_writes() -> None:
    """Keep Mizan pinned to the reviewed npm release, opt-in, and review-gated for writes and unlisted tools."""
    manifest = _FILESYSTEM.with_name("mcp.mizan.json")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=manifest.name)
    assert payload["id"] == "mcp.mizan"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {
        "kind": "package-launcher",
        "command": "npx",
        "package": "mizan-os@1.3.4",
    }
    declared = {tool["name"]: tool["state"] for tool in payload["tools"]}
    assert "allow" not in declared.values()
    assert declared == {
        "brain_search_lessons": "inherit",
        "brain_search_components": "inherit",
        "brain_get_ops_state": "inherit",
        "brain_log_decision": "review",
        "other": "review",
    }
    assert mcp_tool_state(payload, "brain_search_lessons") == "inherit"
    assert mcp_tool_state(payload, "brain_log_decision") == "review"
    assert mcp_tool_state(payload, "unlisted_future_tool") == "review"


def test_mizan_stays_inert_until_local_admin_enable() -> None:
    """Keep Mizan defaults inert until a local administrator enables the external catalog entry."""
    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="npx",
        args=("-y", "mizan-os@1.3.4", "mcp"),
        transport="stdio",
    )
    read_artifact = build_tool_call_artifact(
        harness="codex",
        server_name="brain-hub",
        tool_name="brain_search_lessons",
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    write_artifact = build_tool_call_artifact(
        harness="codex",
        server_name="brain-hub",
        tool_name="brain_log_decision",
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    catalog_id = "command.mcp-mizan"
    assert apply_contributed_mcp_decision(_AuthorityStore(), read_artifact, "allow") is None
    assert apply_contributed_mcp_decision(_AuthorityStore(), write_artifact, "allow") is None
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(cloud_only, write_artifact, "allow") is None
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(enabled, read_artifact, "allow") is None
    decision = apply_contributed_mcp_decision(enabled, write_artifact, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")
    assert apply_contributed_mcp_decision(enabled, write_artifact, "block") is None

