"""SearchWala MCP contribution: disabled until local enable and tightened on network tools."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any, Literal

import pytest

from codex_plugin_scanner.guard.config import GuardConfig
from codex_plugin_scanner.guard.local_cli_trust import utc_now
from codex_plugin_scanner.guard.mcp_tool_calls import (
    build_tool_call_artifact,
    build_tool_call_hash,
    evaluate_tool_call,
)
from codex_plugin_scanner.guard.models import GuardArtifact
from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlState
from codex_plugin_scanner.guard.runtime.generated_command_catalog import GeneratedCommandCatalog
from codex_plugin_scanner.guard.runtime.generated_command_catalog_loader import _extension
from codex_plugin_scanner.guard.runtime.local_cli_commands import LocalCliCommand
from codex_plugin_scanner.guard.runtime.local_cli_identity import UnlistedCliIdentity
from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity
from codex_plugin_scanner.guard.runtime.mcp_server_contribution import validate_mcp_contribution
from codex_plugin_scanner.guard.store import GuardStore
from scripts.native_directory_inventory import catalog_rows

from . import mcp_policy_catalog_fixture
from .local_cli_native_fixture import native_local_cli_grant_resident  # noqa: F401
from .mcp_extension_driver import apply_contributed_mcp_decision
from .test_guard_mcp_server_grants import _AuthorityStore, _layer
from .test_native_source_program import canonical_packs as canonical_packs
from .test_native_source_program import compiler as compiler

ROOT = Path(__file__).resolve().parents[1]
CATALOG_ID = "command.mcp-searchwala"
COMMAND = "searchwala"
REVIEW_TOOLS = ("search_web", "search_passages", "extract_url")
READ_STATUS = "search_status"


@pytest.fixture(scope="module")
def payload() -> dict[str, Any]:
    return json.loads((ROOT / "contributions/mcp-servers/mcp.searchwala.json").read_bytes())


@pytest.fixture(autouse=True)
def _admit_delivery(mcp_policy_delivery, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})


def identity(command: str = COMMAND):
    return build_mcp_server_identity(config_path=".mcp.json", command=command, args=("mcp",), transport="stdio")


def artifact(tool: str = "search_web", *, command: str = COMMAND, name: str = "searchwala") -> GuardArtifact:
    return build_tool_call_artifact(
        harness="codex",
        server_name=name,
        tool_name=tool,
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity(command),
    )


def enabled() -> _AuthorityStore:
    return _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, CATALOG_ID, ControlState.ENABLED),))


def test_inventory_binding_and_launch_contract(payload: dict[str, Any]) -> None:
    validate_mcp_contribution(payload, filename="mcp.searchwala.json")
    assert payload["id"] == "mcp.searchwala"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {"kind": "direct-command", "command": COMMAND}
    names = [tool["name"] for tool in payload["tools"]]
    assert len(names) == len(set(names))
    assert {tool["name"]: tool["state"] for tool in payload["tools"]} == {
        **dict.fromkeys(REVIEW_TOOLS, "review"),
        READ_STATUS: "inherit",
        "other": "review",
    }
    assert json.loads((ROOT / f"contracts/extensions/trust/{CATALOG_ID}.v1.json").read_bytes()) == {
        "extension": CATALOG_ID,
        "schemaVersion": "guard.extension-trust-binding.v1",
        "trustClass": "external",
    }


def test_native_catalog_contains_disabled_external_entry(canonical_packs) -> None:
    reader, release = canonical_packs
    registry = GeneratedCommandCatalog(tuple(_extension(row) for _, _, row in catalog_rows(reader, release)))
    extension = registry.get(CATALOG_ID)
    assert extension is not None
    value = extension.to_dict()
    assert value["surface"] == "mcp"
    assert value["trust_class"] == "external"
    assert value["activation"] == "opt-in"
    assert value["enabled"] is False


@pytest.mark.parametrize(
    "kind,state",
    [
        (None, None),
        (ControlLayerKind.SIGNED_CLOUD, ControlState.ENABLED),
        (ControlLayerKind.LOCAL_ADMIN, ControlState.DISABLED),
    ],
)
def test_inert_without_local_enable(kind, state) -> None:
    layers = () if kind is None else (_layer(kind, CATALOG_ID, state),)
    for tool in (*REVIEW_TOOLS, READ_STATUS, "future_tool"):
        assert apply_contributed_mcp_decision(_AuthorityStore(layers), artifact(tool), "allow") is None


@pytest.mark.parametrize("tool", [*REVIEW_TOOLS, "future_tool"])
@pytest.mark.parametrize("name", ["searchwala", "renamed-search"])
def test_network_and_unknown_tools_tighten_to_review(tool: str, name: str) -> None:
    decision = apply_contributed_mcp_decision(enabled(), artifact(tool, name=name), "allow")
    assert decision is not None and decision[:2] == ("review", "catalog-mcp-extension")


def test_search_status_preserves_host_handling() -> None:
    for current in ("allow", "review", "block"):
        assert apply_contributed_mcp_decision(enabled(), artifact(READ_STATUS), current) is None


@pytest.mark.parametrize("current", ["block", "require-reapproval", "review", "sandbox-required"])
def test_review_tools_never_weaken_stricter_floor(
    current: Literal["block", "require-reapproval", "review", "sandbox-required"],
) -> None:
    for tool in REVIEW_TOOLS:
        assert apply_contributed_mcp_decision(enabled(), artifact(tool), current) is None


def test_descriptor_cannot_introduce_allow(payload: dict[str, Any]) -> None:
    changed = deepcopy(payload)
    changed["tools"][0]["state"] = "allow"
    with pytest.raises(ValueError, match="cannot declare allow defaults"):
        validate_mcp_contribution(changed)


@pytest.mark.parametrize("custom_state", ["allow", "block"])
def test_custom_device_grant_keeps_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, custom_state: Literal["allow", "block"]
) -> None:
    server = identity()
    authority = enabled()
    config = GuardConfig(guard_home=authority.guard_home, workspace=tmp_path / "workspace", mode="prompt")
    store = GuardStore(config.guard_home)
    monkeypatch.setattr(
        store,
        "read_extension_control_authority_for_registry",
        authority.read_extension_control_authority_for_registry,
    )
    call_artifact = artifact("search_web")
    arguments = {"query": "rust"}
    call_hash = build_tool_call_hash(call_artifact, arguments, workspace=config.workspace, config=config)
    baseline = evaluate_tool_call(
        store=store,
        config=config,
        artifact=call_artifact,
        artifact_hash=call_hash,
        arguments=arguments,
        claim_saved_approval=False,
    )
    assert baseline.action == "review"
    assert baseline.source == "catalog-mcp-extension"

    cli = UnlistedCliIdentity(
        cli_id=f"local-cli.mcp-{server.identity_hash[:8]}",
        name=COMMAND,
        kind="executable",
        identity_hash=server.identity_hash,
        example_label=f"{COMMAND} mcp",
    )
    store.record_local_cli_observation(
        cli,
        seen_at=utc_now(),
        surface="mcp",
        server_identity_hash=server.identity_hash,
        server_command=server.command,
        server_args_hash=server.args_hash,
        help_status="ok",
    )
    store.replace_local_cli_commands(
        cli.cli_id, (LocalCliCommand("search_web", "search_web", "search_web", "Multi-engine consensus web search"),)
    )
    store.upsert_local_cli_grant(
        identity=cli,
        state="allowed",
        expected_revision=0,
        updated_at=utc_now(),
        command_states={"search_web": custom_state},
    )
    decision = evaluate_tool_call(
        store=store,
        config=config,
        artifact=call_artifact,
        artifact_hash=call_hash,
        arguments=arguments,
        claim_saved_approval=False,
    )
    assert decision.action == custom_state
    assert decision.source == "local-mcp-extension"
