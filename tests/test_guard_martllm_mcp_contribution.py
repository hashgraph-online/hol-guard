"""The MartLLM contribution applies review defaults only after local enablement."""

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

_MANIFEST = Path(__file__).resolve().parents[1] / "contributions/mcp-servers/mcp.martllm.json"
_CATALOG_ID = "command.mcp-martllm"


def test_martllm_tool_review_requires_local_opt_in(mcp_policy_delivery, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})

    payload = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=_MANIFEST.name)
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert all(row["state"] != "allow" for row in payload["tools"])
    spending = ("start_video", "generate_image", "publish_to", "vault_call", "meta_ads_launch", "unlisted_future_tool")
    for tool in spending:
        assert mcp_tool_state(payload, tool) == "review"
    for tool in ("quote", "balance", "list_models", "wait_job"):
        assert mcp_tool_state(payload, tool) == "inherit"

    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="https://api.martllm.com/mcp/connect",
        args=(),
        transport="http",
    )
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="martllm",
        tool_name="start_video",
        source_scope="project",
        config_path=".mcp.json",
        transport="http",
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
