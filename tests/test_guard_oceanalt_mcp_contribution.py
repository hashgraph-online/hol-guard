"""OceanAlt's hosted MCP contribution stays external, opt-in and tightening-only."""

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from codex_plugin_scanner.guard.mcp_tool_calls import build_tool_call_artifact
from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlState
from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity

from . import mcp_policy_catalog_fixture
from .mcp_extension_driver import apply_contributed_mcp_decision
from .test_guard_mcp_server_grants import _AuthorityStore, _layer

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "contributions/mcp-servers/mcp.oceanalt.json"
SCHEMA = ROOT / "contracts/mcp-servers/contribution.v1.schema.json"
TRUST = ROOT / "contracts/extensions/trust/command.mcp-oceanalt.v1.json"


def test_oceanalt_mcp_profile_schema_and_policy() -> None:
    profile = json.loads(PROFILE.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(profile)
    assert profile["id"] == "mcp.oceanalt"
    assert profile["launch"] == {
        "kind": "remote-http",
        "url": "https://oceanalt.com/api/mcp",
        "serverNames": ["oceanalt"],
    }
    assert profile["trustClass"] == "external"
    assert profile["activation"] == "opt-in"
    tools = {tool["name"]: tool["state"] for tool in profile["tools"]}
    for name in ("check_payment_request", "attest_control_baseline", "other"):
        assert tools[name] == "review"
    for name in (
        "payment_decision",
        "screen_address",
        "screen_endpoint",
        "counterparty_control_baseline",
        "baseline_controls",
        "resolve_agent_identity",
        "recent_flagged",
        "verify_payment_requirements",
        "check_calldata_intent",
        "payee_decide",
        "evidence_bundle",
    ):
        assert tools[name] == "inherit"
    assert "allow" not in tools.values()
    assert "block" not in tools.values()


def test_oceanalt_mcp_trust_binding_is_external() -> None:
    binding = json.loads(TRUST.read_text(encoding="utf-8"))
    assert binding == {
        "extension": "command.mcp-oceanalt",
        "schemaVersion": "guard.extension-trust-binding.v1",
        "trustClass": "external",
    }


def test_oceanalt_tool_review_requires_local_opt_in(mcp_policy_delivery, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})
    catalog_id = "command.mcp-oceanalt"
    identity = build_mcp_server_identity(
        config_path=".mcp.json", command="https://oceanalt.com/api/mcp", args=(), transport="http"
    )
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="oceanalt",
        tool_name="check_payment_request",
        source_scope="project",
        config_path=".mcp.json",
        transport="http",
        server_identity=identity,
    )
    assert apply_contributed_mcp_decision(_AuthorityStore(), artifact, "allow") is None
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(cloud, artifact, "allow") is None
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    decision = apply_contributed_mcp_decision(local, artifact, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")
    assert apply_contributed_mcp_decision(local, artifact, "block") is None
