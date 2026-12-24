"""clipcmd's read-only terminal-history tools keep Guard's usual handling."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Final

import pytest

from codex_plugin_scanner.guard.models import GuardAction, GuardArtifact
from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlState
from codex_plugin_scanner.guard.runtime.generated_command_catalog import GeneratedCommandCatalog
from codex_plugin_scanner.guard.runtime.generated_command_catalog_loader import _extension
from codex_plugin_scanner.guard.runtime.local_cli_commands import LocalCliCommand
from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity
from codex_plugin_scanner.guard.runtime.mcp_server_contribution import validate_mcp_contribution
from codex_plugin_scanner.guard.store import GuardStore
from scripts.native_directory_inventory import catalog_rows
from tests.legacy_mcp_driver.legacy_tool_calls import build_tool_call_artifact

from . import mcp_policy_catalog_fixture
from .local_cli_native_fixture import native_local_cli_grant_resident  # noqa: F401
from .mcp_contribution_client import mcp_tool_state
from .mcp_extension_driver import apply_contributed_mcp_decision, apply_local_mcp_extension_decision
from .test_guard_local_mcp_grants import _enroll
from .test_guard_mcp_server_grants import _AuthorityStore, _layer
from .test_native_source_program import canonical_packs as canonical_packs
from .test_native_source_program import compiler as compiler

_ROOT: Final = Path(__file__).resolve().parents[1]
_SOURCE: Final = _ROOT / "contributions/mcp-servers/mcp.clipcmd.json"
_CATALOG_ID: Final = "command.mcp-clipcmd"
# Every tool `clipcmd mcp` lists in clipcmd 0.1.3. Each one only reads the daemon's in-memory history.
_TOOLS: Final = ("get_command_output", "list_recent_commands", "get_last_failure", "search_output")
# The documented `clipcmd mcp` launch from any install location, and the node launch `clipcmd init` writes.
_LAUNCHES: Final = (
    ("clipcmd", ("mcp",)),
    ("/opt/fixture/bin/clipcmd", ("mcp",)),
    (r"C:\fixture\npm\clipcmd.cmd", ("mcp",)),
    ("node", ("/opt/fixture/lib/node_modules/clipcmd/bin/clipcmd.js", "mcp")),
)


@pytest.fixture(autouse=True)
def _clipcmd_catalog(mcp_policy_delivery, monkeypatch: pytest.MonkeyPatch) -> None:
    """Admit this contribution through the shared installed-pack fixture."""
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})


def _payload() -> dict[str, object]:
    payload = json.loads(_SOURCE.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _artifact(tool_name: str, command: str = "clipcmd", args: tuple[str, ...] = ("mcp",)) -> GuardArtifact:
    identity = build_mcp_server_identity(config_path="", command=command, args=args, transport="stdio", env={})
    return build_tool_call_artifact(
        harness="claude-code",
        server_name="clipcmd",
        tool_name=tool_name,
        source_scope="user",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )


def test_source_is_an_external_opt_in_direct_command_with_its_binding() -> None:
    payload = _payload()
    validate_mcp_contribution(payload, filename=_SOURCE.name)
    assert payload["id"] == "mcp.clipcmd"
    assert (payload["trustClass"], payload["activation"]) == ("external", "opt-in")
    assert payload["launch"] == {"kind": "direct-command", "command": "clipcmd"}
    binding = json.loads((_ROOT / f"contracts/extensions/trust/{_CATALOG_ID}.v1.json").read_text(encoding="utf-8"))
    assert binding == {
        "extension": _CATALOG_ID,
        "schemaVersion": "guard.extension-trust-binding.v1",
        "trustClass": "external",
    }


def test_catalog_is_external_and_off(canonical_packs) -> None:
    reader, release = canonical_packs
    registry = GeneratedCommandCatalog(tuple(_extension(row) for _, _, row in catalog_rows(reader, release)))
    extension = registry.get(_CATALOG_ID)
    assert extension is not None
    payload = extension.to_dict()
    assert payload["enabled"] is False
    assert payload["trust_class"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["mcp_launch"] == {"kind": "direct-command", "command": "clipcmd"}


def test_declares_exactly_the_clipcmd_tools_and_each_inherits() -> None:
    """Pin the list so this entry is revisited whenever clipcmd adds or renames a tool."""
    payload = _payload()
    declared = {tool["name"]: tool["state"] for tool in payload["tools"]}
    assert declared.keys() == {*_TOOLS, "other"}
    assert set(declared.values()) == {"inherit"}
    for tool_name in (*_TOOLS, "unknown_future_tool"):
        assert mcp_tool_state(payload, tool_name) == "inherit"


@pytest.mark.parametrize(
    "layers",
    (
        (),
        ((ControlLayerKind.LOCAL_ADMIN, ControlState.ENABLED),),
        ((ControlLayerKind.LOCAL_ADMIN, ControlState.DISABLED),),
        ((ControlLayerKind.SIGNED_CLOUD, ControlState.ENABLED),),
    ),
    ids=("inert", "local-admin-enabled", "local-admin-disabled", "signed-cloud-enabled"),
)
@pytest.mark.parametrize("command,args", _LAUNCHES)
@pytest.mark.parametrize("current_action", ("allow", "review", "block"))
def test_never_decides_so_guard_keeps_its_usual_handling(
    layers: tuple[tuple[ControlLayerKind, ControlState], ...],
    command: str,
    args: tuple[str, ...],
    current_action: GuardAction,
) -> None:
    """Enabled or not, the entry neither tightens an allow nor relaxes a review or block."""
    store = _AuthorityStore(tuple(_layer(kind, _CATALOG_ID, state) for kind, state in layers))
    for tool_name in (*_TOOLS, "unknown_future_tool"):
        assert apply_contributed_mcp_decision(store, _artifact(tool_name, command, args), current_action) is None


@pytest.mark.parametrize("state", ("allow", "review", "block"))
def test_custom_device_grant_decides_over_the_enabled_contribution(state: str) -> None:
    artifact = _artifact("get_command_output")
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, _CATALOG_ID, ControlState.ENABLED),))
    store = GuardStore(enabled.guard_home)
    assert apply_contributed_mcp_decision(store, artifact, "review") is None
    _enroll(
        store,
        build_mcp_server_identity(config_path="", command="clipcmd", args=("mcp",), transport="stdio", env={}),
        states={"get_command_output": state},
        example_label="clipcmd mcp",
        commands=(
            LocalCliCommand(
                "get_command_output", "get_command_output", "get_command_output", "Read a command and its output"
            ),
        ),
    )
    granted = apply_local_mcp_extension_decision(store, artifact, "review")
    assert granted is not None
    assert granted[:2] == (state, "local-mcp-extension")
