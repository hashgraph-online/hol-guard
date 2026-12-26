"""Apply SpecPrism review defaults only after local enablement."""

from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlState
from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity
from tests.legacy_mcp_driver.legacy_tool_calls import build_tool_call_artifact

from . import mcp_policy_catalog_fixture
from .mcp_extension_driver import apply_contributed_mcp_decision
from .test_guard_mcp_server_grants import _AuthorityStore, _layer


def test_specprism_requires_review_only_after_local_enablement(mcp_policy_delivery, monkeypatch):
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})
    catalog_id = "command.mcp-specprism"
    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command="uvx",
        args=("--from", "specprism[mcp]", "specprism", "mcp"),
        transport="stdio",
    )
    disabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.DISABLED),))
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    for tool in ("check", "unlisted_future_tool"):
        artifact = build_tool_call_artifact(
            harness="codex",
            server_name="specprism",
            tool_name=tool,
            source_scope="project",
            config_path=".mcp.json",
            transport="stdio",
            server_identity=identity,
        )
        for store in (_AuthorityStore(), disabled, cloud):
            assert apply_contributed_mcp_decision(store, artifact, "allow") is None
        decision = apply_contributed_mcp_decision(local, artifact, "allow")
        assert decision is not None
        assert decision[:2] == ("review", "catalog-mcp-extension")
        assert apply_contributed_mcp_decision(local, artifact, "block") is None
