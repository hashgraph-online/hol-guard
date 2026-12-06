"""beesum-mcp direct-command defaults stay inert until local activation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.mcp_tool_calls import build_tool_call_artifact
from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlState
from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity
from codex_plugin_scanner.guard.runtime.mcp_server_contribution import validate_mcp_contribution

from .local_cli_native_fixture import native_local_cli_grant_resident  # noqa: F401
from .mcp_extension_driver import apply_contributed_mcp_decision
from .test_guard_mcp_server_grants import _AuthorityStore, _layer

ROOT = Path(__file__).resolve().parents[1]
CATALOG_ID = "command.mcp-beesum-mcp"
MANIFEST = ROOT / "contributions/mcp-servers/mcp.beesum-mcp.json"


def artifact(tool="summarize_url", command="beesum-mcp", args=(), transport="stdio"):
    """Build a Codex tool-call artifact for a stdio beesum-mcp launch."""
    identity = build_mcp_server_identity(config_path="", command=command, args=args, transport=transport)
    return build_tool_call_artifact(
        harness="codex",
        server_name="beesum",
        tool_name=tool,
        source_scope="project",
        config_path=".mcp.json",
        transport=transport,
        server_identity=identity,
    )


def enabled_store():
    """Create a test authority store with the beesum profile locally enabled."""
    return _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, CATALOG_ID, ControlState.ENABLED),))


def test_inventory_policy_and_trust_binding():
    payload = json.loads(MANIFEST.read_bytes())
    validate_mcp_contribution(payload, filename=MANIFEST.name)
    assert payload["launch"] == {"kind": "direct-command", "command": "beesum-mcp"}
    assert payload["activation"] == "opt-in"
    assert payload["trustClass"] == "external"
    defaults = {row["name"]: row["state"] for row in payload["tools"]}
    assert len(defaults) == len(payload["tools"])
    assert defaults == {
        "get_transcript": "review",
        "summarize_url": "review",
        "summarize_transcript": "review",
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


def test_enabled_summarize_strengthens_allow_to_review():
    decision = apply_contributed_mcp_decision(enabled_store(), artifact(), "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")


def test_enabled_transcript_read_strengthens_allow_to_review():
    decision = apply_contributed_mcp_decision(enabled_store(), artifact("get_transcript"), "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")


def test_unlisted_tool_takes_the_other_row():
    decision = apply_contributed_mcp_decision(enabled_store(), artifact("download_video"), "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")


@pytest.mark.parametrize("current", ["block", "require-reapproval", "review", "sandbox-required"])
def test_stronger_floors_are_preserved(current):
    assert apply_contributed_mcp_decision(enabled_store(), artifact(), current) is None


@pytest.mark.parametrize(
    "command",
    [
        "beesum-mcp",
        "BEESUM-MCP.EXE",
        "/usr/local/bin/beesum-mcp",
        r"C:\\tools\\beesum-mcp.exe",
        "beesum-mcp.cmd",
    ],
)
def test_matches_portable_stdio_basename(command):
    decision = apply_contributed_mcp_decision(enabled_store(), artifact(command=command), "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")


@pytest.mark.parametrize(
    "command,args,transport",
    [
        ("other-mcp", (), "stdio"),
        ("beesum-min", (), "stdio"),
        ("sh", ("-c", "beesum-mcp"), "stdio"),
        ("dotnet", ("tool", "run", "beesum-mcp"), "stdio"),
        ("beesum-mcp", (), "http"),
    ],
)
def test_does_not_match_other_servers_wrappers_or_transports(command, args, transport):
    candidate = artifact(command=command, args=args, transport=transport)
    assert apply_contributed_mcp_decision(enabled_store(), candidate, "allow") is None
