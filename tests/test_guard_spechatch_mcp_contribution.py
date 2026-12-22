"""The spechatch contribution applies review defaults only after local enablement."""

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

_MANIFEST = Path(__file__).resolve().parents[1] / "contributions/mcp-servers/mcp.spechatch.json"
_CATALOG_ID = "command.mcp-spechatch"


@pytest.mark.parametrize("review_tool", ("spechatch_verify", "spechatch_doctor"))
def test_spechatch_tool_review_requires_local_opt_in(
    mcp_policy_delivery, monkeypatch: pytest.MonkeyPatch, review_tool: str
) -> None:
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})

    payload = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=_MANIFEST.name)
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert all(row["state"] != "allow" for row in payload["tools"])
    for tool in (
        review_tool,
        "spechatch_security",
        "spechatch_spec_lifecycle",
        "spechatch_test_run",
        "unlisted_future_tool",
    ):
        assert mcp_tool_state(payload, tool) == "review"
    for tool in ("spechatch_context", "spechatch_epic"):
        assert mcp_tool_state(payload, tool) == "inherit"

    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="spechatch",
        args=("mcp",),
        transport="stdio",
    )
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="spechatch",
        tool_name=review_tool,
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, _CATALOG_ID, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(cloud, artifact, "allow") is None
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, _CATALOG_ID, ControlState.ENABLED),))
    decision = apply_contributed_mcp_decision(local, artifact, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")
    assert apply_contributed_mcp_decision(local, artifact, "block") is None
