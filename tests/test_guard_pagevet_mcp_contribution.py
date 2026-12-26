"""PageVet is external, opt-in, and only tightens policy for its two page tools."""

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

_PAGEVET = Path(__file__).resolve().parents[1] / "contributions/mcp-servers/mcp.pagevet.json"
_CATALOG_ID = "command.mcp-pagevet"


def _payload() -> dict[str, object]:
    payload = json.loads(_PAGEVET.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


@pytest.fixture
def _catalog_delivery(mcp_policy_delivery, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})


def test_pagevet_contribution_is_external_opt_in() -> None:
    payload = _payload()
    validate_mcp_contribution(payload, filename=_PAGEVET.name)
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {"kind": "direct-command", "command": "pagevet-mcp"}
    assert payload["tools"] == [
        {"name": "scan_page", "state": "review"},
        {"name": "check_ai_access", "state": "review"},
        {"name": "other", "state": "review"},
    ]


@pytest.mark.usefixtures("_catalog_delivery")
@pytest.mark.parametrize("tool", ["scan_page", "check_ai_access", "unlisted_future_tool"])
def test_pagevet_tools_require_review_only_after_local_admin_enable(tool: str) -> None:
    assert mcp_tool_state(_payload(), tool) == "review"
    identity = build_mcp_server_identity(
        config_path=".mcp.json", command="/usr/local/bin/pagevet-mcp", args=(), transport="stdio"
    )
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="pagevet",
        tool_name=tool,
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, _CATALOG_ID, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(cloud_only, artifact, "allow") is None
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, _CATALOG_ID, ControlState.ENABLED),))
    decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")
    assert apply_contributed_mcp_decision(enabled, artifact, "block") is None
