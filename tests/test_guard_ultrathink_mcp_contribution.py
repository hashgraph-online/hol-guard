"""The Ultrathink Agent Decision Desk contribution stays opt-in and reviews uploads, URL extracts, and unknown tools."""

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

_MANIFEST = Path(__file__).resolve().parents[1] / "contributions/mcp-servers/mcp.ultrathink.json"
_CATALOG_ID = "command.mcp-ultrathink"
_ENDPOINT = "https://api.eurocompliancestudio.com/mcp"

_REVIEW_TOOLS = (
    "validate_einvoice_xml",
    "generate_einvoice_xml",
    "sanitize_shopify_hts_csv",
    "repair_eudr_geojson",
    "check_eudr_forest_risk",
    "validate_cbam_xml",
    "generate_eu_gpsr_safety_block",
    "generate_cpsc_cpc",
    "generate_bfsg_statement",
    "generate_eu_dpp",
    "safe_web_extract",
    "substack_archive",
)
_PUBLIC_READ_TOOLS = (
    "equity_dd_verdict",
    "prediction_market_edge",
    "token_safety_verdict",
    "company_compliance_dd",
    "sec_form4_cash_buys",
    "tariff_hts_lookup",
    "global_product_recalls",
)


def test_ultrathink_tool_review_requires_local_opt_in(mcp_policy_delivery, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})

    payload = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=_MANIFEST.name)
    assert payload["id"] == "mcp.ultrathink"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"]["kind"] == "remote-http"
    assert payload["launch"]["url"] == _ENDPOINT
    assert all(row["state"] != "allow" for row in payload["tools"])

    for tool in (*_REVIEW_TOOLS, "unlisted_future_tool"):
        assert mcp_tool_state(payload, tool) == "review"
    for tool in _PUBLIC_READ_TOOLS:
        assert mcp_tool_state(payload, tool) == "inherit"

    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command=_ENDPOINT,
        args=(),
        transport="http",
    )
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, _CATALOG_ID, ControlState.ENABLED),))
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, _CATALOG_ID, ControlState.ENABLED),))

    for tool_name in ("validate_einvoice_xml", "safe_web_extract", "unlisted_future_tool"):
        artifact = build_tool_call_artifact(
            harness="codex",
            server_name="ultrathink",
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

    for tool_name in ("equity_dd_verdict", "prediction_market_edge", "token_safety_verdict"):
        artifact = build_tool_call_artifact(
            harness="codex",
            server_name="ultrathink",
            tool_name=tool_name,
            source_scope="project",
            config_path=".mcp.json",
            transport="http",
            server_identity=identity,
        )
        assert apply_contributed_mcp_decision(local, artifact, "allow") is None
        assert apply_contributed_mcp_decision(local, artifact, "review") is None
        assert apply_contributed_mcp_decision(local, artifact, "block") is None

    wrong_identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="https://example.invalid/mcp",
        args=(),
        transport="http",
    )
    wrong_artifact = build_tool_call_artifact(
        harness="codex",
        server_name="ultrathink",
        tool_name="safe_web_extract",
        source_scope="project",
        config_path=".mcp.json",
        transport="http",
        server_identity=wrong_identity,
    )
    assert apply_contributed_mcp_decision(local, wrong_artifact, "allow") is None
