"""fynk MCP contribution: inert until local enable, review-only, and never weakens host policy."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any, Literal

import pytest

from codex_plugin_scanner.guard.mcp_tool_calls import build_tool_call_artifact
from codex_plugin_scanner.guard.models import GuardArtifact
from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlState
from codex_plugin_scanner.guard.runtime.generated_command_catalog import GeneratedCommandCatalog
from codex_plugin_scanner.guard.runtime.generated_command_catalog_loader import _extension
from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity
from codex_plugin_scanner.guard.runtime.mcp_server_contribution import validate_mcp_contribution
from scripts.native_directory_inventory import catalog_rows

from . import mcp_policy_catalog_fixture
from .local_cli_native_fixture import native_local_cli_grant_resident  # noqa: F401
from .mcp_extension_driver import apply_contributed_mcp_decision
from .test_guard_mcp_server_grants import _AuthorityStore, _layer
from .test_native_source_program import canonical_packs as canonical_packs
from .test_native_source_program import compiler as compiler

ROOT = Path(__file__).resolve().parents[1]
CATALOG_ID = "command.mcp-fynk"
ENDPOINT = "https://app.fynk.com/mcp"
SERVER_NAMES = ("fynk", "fynk-mcp", "fynk-mcp-server")
ADDED_IN_1_1 = (
    "delete-document-signature-block",
    "delete-document-party",
    "create-document-user",
    "update-document-user",
    "delete-document-user",
    "invite-account-users",
)
REVIEW_TOOLS = (
    "move-document-to-signing-stage",
    "create-document-from-template",
    "move-document-to-review-stage",
    "move-document-to-done-stage",
    "create-document-signatory",
    "update-document-signatory",
    "delete-document-signatory",
    "delete-document-signature-block",
    "delete-document-party",
    "create-document-user",
    "update-document-user",
    "delete-document-user",
    "delete-account-document-type",
    "delete-account-metadata",
    "delete-account-tag",
    "delete-account-team",
    "delete-template-dynamic-field",
    "delete-template-party",
    "delete-template-signature-block",
    "replace-template-content",
    "set-template-published-state",
    "attach-account-users-to-team",
    "detach-account-users-from-team",
    "invite-account-users",
)
INHERITED_EDITS = ("archive-document", "restore-document")
READS = ("list-documents", "list-templates", "get-document-info", "search-document-text")
UNLISTED = "future-tool"


@pytest.fixture(scope="module")
def payload() -> dict[str, Any]:
    return json.loads((ROOT / "contributions/mcp-servers/mcp.fynk.json").read_bytes())


@pytest.fixture(autouse=True)
def _admit_delivery(mcp_policy_delivery, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})


def artifact(tool: str, *, url: str = ENDPOINT, server_name: str = "fynk") -> GuardArtifact:
    identity = build_mcp_server_identity(config_path=".mcp.json", command=url, args=(), transport="http")
    return build_tool_call_artifact(
        harness="codex",
        server_name=server_name,
        tool_name=tool,
        source_scope="project",
        config_path=".mcp.json",
        transport="http",
        server_identity=identity,
    )


def name_only_artifact(tool: str, server_name: str) -> GuardArtifact:
    return GuardArtifact(
        artifact_id=f"codex:runtime:project:{server_name}:{tool}",
        name=f"{server_name}:{tool}",
        harness="codex",
        artifact_type="tool_call",
        source_scope="project",
        config_path=".mcp.json",
        command=tool,
        transport="http",
        metadata={"server_name": server_name, "mcp_tool_identity": {"tool_name": tool}},
    )


def enabled() -> _AuthorityStore:
    return _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, CATALOG_ID, ControlState.ENABLED),))


def assert_review(decision: tuple[str, str, str] | None, tool: str) -> None:
    assert decision is not None, tool
    assert decision[:2] == ("review", "catalog-mcp-extension"), tool


def test_inventory_binding_and_launch_contract(payload: dict[str, Any]) -> None:
    validate_mcp_contribution(payload, filename="mcp.fynk.json")
    assert payload["id"] == "mcp.fynk"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {"kind": "remote-http", "url": ENDPOINT, "serverNames": list(SERVER_NAMES)}
    names = [tool["name"] for tool in payload["tools"]]
    assert len(names) == len(set(names))
    assert {tool["name"]: tool["state"] for tool in payload["tools"]} == {
        **dict.fromkeys(REVIEW_TOOLS, "review"),
        **dict.fromkeys(INHERITED_EDITS, "inherit"),
        "other": "inherit",
    }
    assert set(ADDED_IN_1_1) <= set(REVIEW_TOOLS)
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
def test_inert_without_local_admin_enable(kind, state) -> None:
    layers = () if kind is None else (_layer(kind, CATALOG_ID, state),)
    for tool in (*REVIEW_TOOLS, *READS, *INHERITED_EDITS, UNLISTED):
        assert apply_contributed_mcp_decision(_AuthorityStore(layers), artifact(tool), "allow") is None, tool


@pytest.mark.parametrize("tool", ADDED_IN_1_1)
def test_tools_added_in_1_1_review_only_after_local_admin_enable(tool: str) -> None:
    assert apply_contributed_mcp_decision(_AuthorityStore(), artifact(tool), "allow") is None
    assert_review(apply_contributed_mcp_decision(enabled(), artifact(tool), "allow"), tool)


@pytest.mark.parametrize("server_name", ["fynk", "company-contracts"])
def test_every_review_tool_tightens_on_the_official_endpoint(server_name: str) -> None:
    for tool in REVIEW_TOOLS:
        decision = apply_contributed_mcp_decision(enabled(), artifact(tool, server_name=server_name), "allow")
        assert_review(decision, tool)


@pytest.mark.parametrize("current", ["allow", "review", "block"])
def test_reads_and_ordinary_edits_keep_host_policy(current: Literal["allow", "review", "block"]) -> None:
    for tool in (*READS, *INHERITED_EDITS, UNLISTED):
        assert apply_contributed_mcp_decision(enabled(), artifact(tool), current) is None, tool


@pytest.mark.parametrize("current", ["block", "require-reapproval", "review", "sandbox-required"])
def test_review_tools_never_weaken_a_stricter_existing_decision(
    current: Literal["block", "require-reapproval", "review", "sandbox-required"],
) -> None:
    for tool in REVIEW_TOOLS:
        assert apply_contributed_mcp_decision(enabled(), artifact(tool), current) is None, tool


def test_descriptor_cannot_introduce_allow(payload: dict[str, Any]) -> None:
    changed = deepcopy(payload)
    changed["tools"][0]["state"] = "allow"
    with pytest.raises(ValueError, match="cannot declare allow defaults"):
        validate_mcp_contribution(changed)


@pytest.mark.parametrize(
    "url",
    [
        "https://app.fynk.com/api/mcp",
        "https://staging.fynk.com/mcp",
        "https://app.fynk.com.example.test/mcp",
        "https://example.test/fynk/mcp",
    ],
)
def test_other_endpoints_do_not_match_even_with_a_listed_server_name(url: str) -> None:
    candidate = artifact("delete-document-party", url=url, server_name="fynk")
    assert apply_contributed_mcp_decision(enabled(), candidate, "allow") is None


@pytest.mark.parametrize("server_name", SERVER_NAMES)
def test_listed_server_names_match_without_endpoint_evidence(server_name: str) -> None:
    candidate = name_only_artifact("delete-document-party", server_name)
    assert_review(apply_contributed_mcp_decision(enabled(), candidate, "allow"), server_name)


@pytest.mark.parametrize("server_name", ["contracts", "fynk-staging", "my-fynk"])
def test_unlisted_server_names_do_not_match_without_endpoint_evidence(server_name: str) -> None:
    candidate = name_only_artifact("delete-document-party", server_name)
    assert apply_contributed_mcp_decision(enabled(), candidate, "allow") is None
