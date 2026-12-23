"""MCPShield package-launcher defaults stay inert until local activation."""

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

_ROOT = Path(__file__).resolve().parents[1]
_MANIFEST = _ROOT / "contributions/mcp-servers/mcp.mcpshield.json"
_CATALOG_ID = "command.mcp-mcpshield"
_REVIEW_TOOLS = (
    "mcpshield_scan",
    "mcpshield_authorize",
    "mcpshield_gateway_status",
    "mcpshield_audit_tail",
    "mcpshield_push_policy",
    "mcpshield_register_server",
    "unlisted_future_tool",
)
_TRUST_BINDING = _ROOT / f"contracts/extensions/trust/{_CATALOG_ID}.v1.json"


def _mcpshield_artifact(
    tool_name: str,
    *,
    command: str = "npx",
    args: tuple[str, ...] = ("-y", "@rashmi2206/mcpshield", "mcp"),
    transport: str = "stdio",
):
    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command=command,
        args=args,
        transport=transport,
    )
    return build_tool_call_artifact(
        harness="codex",
        server_name="mcpshield",
        tool_name=tool_name,
        source_scope="project",
        config_path=".mcp.json",
        transport=transport,
        server_identity=identity,
    )


def test_mcpshield_manifest_schema_and_trust_binding() -> None:
    payload = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=_MANIFEST.name)
    assert payload["id"] == "mcp.mcpshield"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {
        "kind": "package-launcher",
        "command": "npx",
        "package": "@rashmi2206/mcpshield",
    }
    assert all(row["state"] != "allow" for row in payload["tools"])

    assert mcp_tool_state(payload, "mcpshield_remove_server") == "block"
    for review_tool in _REVIEW_TOOLS:
        assert mcp_tool_state(payload, review_tool) == "review"
    assert mcp_tool_state(payload, "mcpshield_validate_policy") == "inherit"

    binding = json.loads(_TRUST_BINDING.read_text(encoding="utf-8"))
    assert binding == {
        "schemaVersion": "guard.extension-trust-binding.v1",
        "extension": _CATALOG_ID,
        "trustClass": "external",
    }


def test_mcpshield_block_and_review_defaults_require_local_opt_in(
    mcp_policy_delivery, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})

    unenabled = _AuthorityStore()
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, _CATALOG_ID, ControlState.ENABLED),))
    disabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, _CATALOG_ID, ControlState.DISABLED),))
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, _CATALOG_ID, ControlState.ENABLED),))

    # 1. Deny fixture: destructive server removal is blocked only when locally enabled.
    deny_artifact = _mcpshield_artifact("mcpshield_remove_server")
    assert apply_contributed_mcp_decision(unenabled, deny_artifact, "allow") is None
    assert apply_contributed_mcp_decision(cloud, deny_artifact, "allow") is None
    assert apply_contributed_mcp_decision(disabled, deny_artifact, "allow") is None

    deny_from_allow = apply_contributed_mcp_decision(local, deny_artifact, "allow")
    assert deny_from_allow is not None
    assert deny_from_allow[:2] == ("block", "catalog-mcp-extension")

    deny_from_review = apply_contributed_mcp_decision(local, deny_artifact, "review")
    assert deny_from_review is not None
    assert deny_from_review[:2] == ("block", "catalog-mcp-extension")

    # 2. Scans, service requests, mutations, and unlisted tools require review.
    for tool_name in _REVIEW_TOOLS:
        review_artifact = _mcpshield_artifact(tool_name)
        assert apply_contributed_mcp_decision(unenabled, review_artifact, "allow") is None
        assert apply_contributed_mcp_decision(cloud, review_artifact, "allow") is None
        assert apply_contributed_mcp_decision(disabled, review_artifact, "allow") is None
        decision = apply_contributed_mcp_decision(local, review_artifact, "allow")
        assert decision is not None
        assert decision[:2] == ("review", "catalog-mcp-extension")
        # Stronger floors are never weakened.
        assert apply_contributed_mcp_decision(local, review_artifact, "block") is None
        assert apply_contributed_mcp_decision(local, review_artifact, "sandbox-required") is None

    # 3. Local policy validation inherits Guard's decision.
    inherit_artifact = _mcpshield_artifact("mcpshield_validate_policy")
    assert apply_contributed_mcp_decision(local, inherit_artifact, "allow") is None
    assert apply_contributed_mcp_decision(local, inherit_artifact, "review") is None
    assert apply_contributed_mcp_decision(local, inherit_artifact, "block") is None

    # 4. Unrelated package names do not match MCPShield defaults.
    unrelated = _mcpshield_artifact(
        "mcpshield_remove_server",
        args=("-y", "@example/other-mcp-server"),
    )
    assert apply_contributed_mcp_decision(local, unrelated, "allow") is None
