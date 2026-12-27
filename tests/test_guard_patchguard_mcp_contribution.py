"""PatchGuard review defaults stay inert until local activation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlState
from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity
from codex_plugin_scanner.guard.runtime.mcp_server_contribution import validate_mcp_contribution
from tests.legacy_mcp_driver.legacy_tool_calls import build_tool_call_artifact

from . import mcp_policy_catalog_fixture
from .local_cli_native_fixture import native_local_cli_grant_resident  # noqa: F401
from .mcp_extension_driver import apply_contributed_mcp_decision
from .test_guard_mcp_server_grants import _AuthorityStore, _layer

ROOT = Path(__file__).resolve().parents[1]
CATALOG_ID = "command.mcp-patchguard"
MANIFEST = ROOT / "contributions/mcp-servers/mcp.patchguard.json"


@pytest.fixture(autouse=True)
def admit_patchguard_policy(mcp_policy_delivery, monkeypatch):
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})


def artifact(tool: str = "scan_repository", package: str = "patchguard@0.2.4"):
    """Build a Codex tool-call artifact for an npx-launched PatchGuard MCP package."""
    identity = build_mcp_server_identity(config_path="", command="npx", args=("-y", package, "mcp"), transport="stdio")
    return build_tool_call_artifact(
        harness="codex",
        server_name="patchguard",
        tool_name=tool,
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )


def enabled_store():
    """Create a test authority store with the PatchGuard profile locally enabled."""
    return _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, CATALOG_ID, ControlState.ENABLED),))


def test_inventory_policy_and_trust_binding():
    payload = json.loads(MANIFEST.read_bytes())
    validate_mcp_contribution(payload, filename=MANIFEST.name)
    assert payload["launch"] == {"kind": "package-launcher", "command": "npx", "package": "patchguard"}
    assert payload["activation"] == "opt-in"
    assert payload["trustClass"] == "external"
    defaults = {row["name"]: row["state"] for row in payload["tools"]}
    assert len(defaults) == len(payload["tools"]) == 6
    assert defaults == {
        "scan_repository": "review",
        "check_supabase_rls": "review",
        "check_edge_functions": "review",
        "check_secrets_and_mcp": "review",
        "generate_rls_fix_sql": "review",
        "other": "review",
    }
    binding = json.loads((ROOT / f"contracts/extensions/trust/{CATALOG_ID}.v1.json").read_bytes())
    assert binding == {
        "schemaVersion": "guard.extension-trust-binding.v1",
        "extension": CATALOG_ID,
        "trustClass": "external",
    }


@pytest.mark.parametrize(
    "kind,state",
    [
        (None, None),
        (ControlLayerKind.SIGNED_CLOUD, ControlState.ENABLED),
        (ControlLayerKind.LOCAL_ADMIN, ControlState.DISABLED),
    ],
)
def test_inert_until_local_enable(kind, state):
    layers = () if kind is None else (_layer(kind, CATALOG_ID, state),)
    assert apply_contributed_mcp_decision(_AuthorityStore(layers), artifact(), "allow") is None


@pytest.mark.parametrize(
    "tool",
    [
        "scan_repository",
        "check_supabase_rls",
        "check_edge_functions",
        "check_secrets_and_mcp",
        "generate_rls_fix_sql",
        "unlisted_future_tool",
    ],
)
def test_enabled_tools_strengthen_allow_to_review(tool):
    decision = apply_contributed_mcp_decision(enabled_store(), artifact(tool), "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")


@pytest.mark.parametrize("current", ["block", "require-reapproval", "review", "sandbox-required"])
def test_stronger_floors_are_preserved(current):
    assert apply_contributed_mcp_decision(enabled_store(), artifact(), current) is None


def test_unrelated_package_does_not_match():
    assert apply_contributed_mcp_decision(enabled_store(), artifact(package="unrelated-mcp"), "allow") is None
