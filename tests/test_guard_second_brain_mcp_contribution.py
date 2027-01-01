"""The Second Brain contribution holds forget and share only after local enablement."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.models import GuardArtifact
from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlState
from codex_plugin_scanner.guard.runtime.mcp_server_contribution import validate_mcp_contribution

from . import mcp_policy_catalog_fixture
from .mcp_contribution_client import mcp_tool_state
from .mcp_extension_driver import apply_contributed_mcp_decision
from .test_guard_mcp_server_grants import _AuthorityStore, _layer

_MANIFEST = Path(__file__).resolve().parents[1] / "contributions/mcp-servers/mcp.second-brain.json"
_CATALOG_ID = "command.mcp-second-brain"


def _name_only_artifact(server_name: str, tool_name: str) -> GuardArtifact:
    """Each install has its own endpoint, so the contribution relies on the configured name."""
    return GuardArtifact(
        artifact_id=f"codex:runtime:project:{server_name}:{tool_name}",
        name=f"{server_name}:{tool_name}",
        harness="codex",
        artifact_type="tool_call",
        source_scope="project",
        config_path=".mcp.json",
        command=tool_name,
        transport="http",
        metadata={"server_name": server_name, "mcp_tool_identity": {"tool_name": tool_name}},
    )


def test_second_brain_forget_and_share_review_requires_local_opt_in(
    mcp_policy_delivery, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})

    payload = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=_MANIFEST.name)
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert all(row["state"] != "allow" for row in payload["tools"])
    for tool in ("remember", "recall", "undo", "unlisted_future_tool"):
        assert mcp_tool_state(payload, tool) == "inherit"

    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, _CATALOG_ID, ControlState.ENABLED),))
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, _CATALOG_ID, ControlState.ENABLED),))
    for server_name, tool in (
        ("second-brain", "remember"),
        ("second-brain", "forget"),
        ("second-brain", "share"),
        ("claude_ai_Second_Brain", "forget"),
    ):
        artifact = _name_only_artifact(server_name, tool)
        assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
        assert apply_contributed_mcp_decision(cloud, artifact, "allow") is None
        decision = apply_contributed_mcp_decision(local, artifact, "allow")
        if tool == "remember":
            assert decision is None
        else:
            assert decision is not None
            assert decision[:2] == ("review", "catalog-mcp-extension")
            assert apply_contributed_mcp_decision(local, artifact, "block") is None
