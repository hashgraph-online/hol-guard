"""Require local opt-in and review for Formscout network requests."""

from pathlib import Path

from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlState
from codex_plugin_scanner.guard.runtime.extension_trust import trust_binding_index
from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity

from tests.legacy_mcp_driver.legacy_tool_calls import build_tool_call_artifact

from . import mcp_policy_catalog_fixture
from .mcp_extension_driver import apply_contributed_mcp_decision
from .test_guard_mcp_server_grants import _AuthorityStore, _layer


def test_formscout_requires_local_opt_in_to_apply_review(mcp_policy_delivery, monkeypatch):
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})
    catalog_id = "command.mcp-formscout"
    bindings = Path(__file__).resolve().parents[1] / "contracts/extensions/trust"
    assert trust_binding_index(bindings)[catalog_id] == "external"

    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="uvx",
        args=("formscout",),
        transport="stdio",
    )
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    off = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.DISABLED),))
    never_enabled = _AuthorityStore()
    for tool in ("find_contact_form", "audit_website", "scan_domains", "unlisted_future_tool"):
        artifact = build_tool_call_artifact(
            harness="codex",
            server_name="formscout",
            tool_name=tool,
            source_scope="project",
            config_path=".mcp.json",
            transport="stdio",
            server_identity=identity,
        )
        for store in (never_enabled, cloud, off):
            assert apply_contributed_mcp_decision(store, artifact, "allow") is None
        decision = apply_contributed_mcp_decision(local, artifact, "allow")
        assert decision is not None
        assert decision[:2] == ("review", "catalog-mcp-extension")
        assert apply_contributed_mcp_decision(local, artifact, "block") is None
