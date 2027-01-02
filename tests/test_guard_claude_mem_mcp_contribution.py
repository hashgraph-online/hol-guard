"""The Claude-Mem contribution holds save_memory and unlisted tools only after local enablement."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlState
from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity
from codex_plugin_scanner.guard.runtime.mcp_server_contribution import validate_mcp_contribution
from tests.legacy_mcp_driver.legacy_tool_calls import build_tool_call_artifact

from . import mcp_policy_catalog_fixture
from .mcp_contribution_client import mcp_tool_state
from .mcp_extension_driver import apply_contributed_mcp_decision
from .test_guard_mcp_server_grants import _AuthorityStore, _layer

_MANIFEST = Path(__file__).resolve().parents[1] / "contributions/mcp-servers/mcp.claude-mem.json"
_CATALOG_ID = "command.mcp-claude-mem"


def test_claude_mem_write_review_requires_local_opt_in(
    mcp_policy_delivery, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})

    payload = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=_MANIFEST.name)
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert all(row["state"] != "allow" for row in payload["tools"])

    for tool in ("search", "timeline", "get_observations", "context", "recent", "memory_hub", "memory_panel"):
        assert mcp_tool_state(payload, tool) == "inherit"
    for tool in ("save_memory", "unlisted_future_tool"):
        assert mcp_tool_state(payload, tool) == "review"

    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="https://cmem.ai/api/mcp",
        args=(),
        transport="http",
    )
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, _CATALOG_ID, ControlState.ENABLED),))
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, _CATALOG_ID, ControlState.ENABLED),))

    read_artifact = build_tool_call_artifact(
        harness="codex",
        server_name="claude-mem",
        tool_name="search",
        source_scope="project",
        config_path=".mcp.json",
        transport="http",
        server_identity=identity,
    )
    assert apply_contributed_mcp_decision(local, read_artifact, "allow") is None

    for tool_name in ("save_memory", "unlisted_future_tool"):
        artifact = build_tool_call_artifact(
            harness="codex",
            server_name="claude-mem",
            tool_name=tool_name,
            source_scope="project",
            config_path=".mcp.json",
            transport="http",
            server_identity=identity,
        )
        assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
        assert apply_contributed_mcp_decision(cloud, artifact, "allow") is None
        decision = apply_contributed_mcp_decision(local, artifact, "allow")
        assert decision is not None
        assert decision[:2] == ("review", "catalog-mcp-extension")
        assert apply_contributed_mcp_decision(local, artifact, "block") is None
