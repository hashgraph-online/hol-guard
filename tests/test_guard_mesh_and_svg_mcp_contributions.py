"""Exercise the packaged mesh and SVG servers through the native MCP policy."""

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
from .mcp_contribution_client import mcp_tool_state
from .mcp_extension_driver import apply_contributed_mcp_decision
from .test_guard_mcp_server_grants import _AuthorityStore, _layer

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def admit_policy(mcp_policy_delivery, monkeypatch):
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})


def _call(args: tuple[str, ...], tool: str, *, tool_schema: dict[str, object] | None = None):
    identity = build_mcp_server_identity(config_path=".mcp.json", command="uvx", args=args, transport="stdio")
    return build_tool_call_artifact(
        harness="codex",
        server_name="asset-tools",
        tool_name=tool,
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
        tool_schema=tool_schema,
    )


_SERVERS = [
    ("mesh-repair", "mesh-repair-mcp@0.14.2", 49, "mesh_check", "mesh_auto_repair"),
    ("svg-verify", "svg-verify-mcp@0.6.0", 13, "svg_check", "svg_verify_export"),
]


# Pathless readers can expose data belonging to another caller of a shared server.
_MESH_WORKSPACE_READERS = {
    "mesh_sessions_list": None,
    "mesh_elements": "session_id",
    "mesh_inspect": "session_id",
    "mesh_trace": "session_id",
    "mesh_builds_list": None,
    "mesh_read_build": "build_id",
    "mesh_operation_status": "operation_id",
    "blender_live_result": "request_id",
}


@pytest.mark.parametrize("slug,package,count,read,write", _SERVERS)
def test_launch_and_tool_inventory(slug: str, package: str, count: int, read: str, write: str) -> None:
    manifest = ROOT / f"contributions/mcp-servers/mcp.{slug}.json"
    payload = json.loads(manifest.read_bytes())
    validate_mcp_contribution(payload, filename=manifest.name)
    assert payload["launch"] == {"kind": "package-launcher", "command": "uvx", "package": package}
    states = {row["name"]: row["state"] for row in payload["tools"]}
    assert len(states) == count + 1
    assert states[read] == "inherit"
    assert states[write] == states["other"] == "review"
    assert mcp_tool_state(payload, "future_tool") == "review"
    assert "allow" not in states.values()
    if slug == "mesh-repair":
        assert states["mesh_build_from_code"] == "block"
        assert states["blender_apply_candidate"] == states["mesh_glb_audit"] == "review"
        assert all(states[tool] == "review" for tool in _MESH_WORKSPACE_READERS)
        assert {name for name, state in states.items() if state == "inherit"} == {"mesh_check", "mesh_file_inspect"}
    else:
        assert all(state == "review" for name, state in states.items() if name != read)

    catalog_id = f"command.mcp-{slug}"
    binding = json.loads((ROOT / f"contracts/extensions/trust/{catalog_id}.v1.json").read_bytes())
    assert binding["extension"] == catalog_id
    assert binding["trustClass"] == "external"


@pytest.mark.usefixtures("admit_policy")
@pytest.mark.parametrize("slug,package,read,write", [(s, p, r, w) for s, p, _, r, w in _SERVERS])
def test_local_opt_in(slug: str, package: str, read: str, write: str) -> None:
    catalog_id = f"command.mcp-{slug}"
    call = _call((package,), write)
    assert apply_contributed_mcp_decision(_AuthorityStore(), call, "allow") is None
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(cloud, call, "allow") is None

    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(enabled, _call((package,), read), "allow") is None
    assert apply_contributed_mcp_decision(enabled, call, "block") is None
    assert apply_contributed_mcp_decision(enabled, _call(("unrelated-mcp",), write), "allow") is None
    for artifact in (call, _call((package.split("@")[0],), "future_tool")):
        decision = apply_contributed_mcp_decision(enabled, artifact, "allow")
        assert decision is not None
        assert decision[:2] == ("review", "catalog-mcp-extension")

    disabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.DISABLED),))
    assert apply_contributed_mcp_decision(disabled, call, "allow") is None


@pytest.mark.usefixtures("admit_policy")
def test_mesh_shared_workspace_readers_require_review() -> None:
    store = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, "command.mcp-mesh-repair", ControlState.ENABLED),))
    package = ("mesh-repair-mcp@0.14.2",)
    # Enumerate sessions, then read geometry by ID; neither schema contains a filesystem path.
    # Apply the same review to build records, traces and recovery results.
    for tool, identifier in _MESH_WORKSPACE_READERS.items():
        properties = {identifier: {"type": "string"}} if identifier else {}
        schema = {"type": "object", "properties": properties, "required": list(properties)}
        artifact = _call(package, tool, tool_schema=schema)
        for current_action in ("allow", "warn"):
            decision = apply_contributed_mcp_decision(store, artifact, current_action)
            assert decision is not None, (tool, current_action)
            assert decision[:2] == ("review", "catalog-mcp-extension"), (tool, current_action)
        assert apply_contributed_mcp_decision(store, artifact, "block") is None
    # File checks keep the existing host policy; this contribution never grants an allow.
    for tool in ("mesh_check", "mesh_file_inspect"):
        artifact = _call(
            package, tool, tool_schema={"type": "object", "properties": {"input_path": {"type": "string"}}}
        )
        assert apply_contributed_mcp_decision(store, artifact, "warn") is None


@pytest.mark.usefixtures("admit_policy")
def test_mesh_code_execution_is_blocked_when_exposed() -> None:
    store = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, "command.mcp-mesh-repair", ControlState.ENABLED),))
    call = _call(("mesh-repair-mcp@0.14.2", "--allow-code-execution"), "mesh_build_from_code")
    decision = apply_contributed_mcp_decision(store, call, "allow")
    assert decision is not None
    assert decision[:2] == ("block", "catalog-mcp-extension")


@pytest.mark.usefixtures("admit_policy")
def test_svg_setup_launcher_reviews_report_output() -> None:
    store = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, "command.mcp-svg-verify", ControlState.ENABLED),))
    call = _call(("--from", "svg-verify-mcp==0.6.0", "svg-verify-mcp"), "svg_targets")
    decision = apply_contributed_mcp_decision(store, call, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")
