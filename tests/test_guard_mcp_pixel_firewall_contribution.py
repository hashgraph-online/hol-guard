"""pixel-firewall's browser tools: review for tools that act on pages, inherit for reads, off until opted in."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Final

import pytest

from codex_plugin_scanner.guard.models import GuardArtifact
from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlState
from codex_plugin_scanner.guard.runtime.generated_command_catalog import GeneratedCommandCatalog
from codex_plugin_scanner.guard.runtime.generated_command_catalog_loader import _extension
from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity
from codex_plugin_scanner.guard.runtime.mcp_server_contribution import validate_mcp_contribution
from scripts.native_directory_inventory import catalog_rows
from tests.legacy_mcp_driver.legacy_tool_calls import build_tool_call_artifact

from . import mcp_policy_catalog_fixture
from .local_cli_native_fixture import native_local_cli_grant_resident  # noqa: F401
from .mcp_contribution_client import mcp_tool_state
from .mcp_extension_driver import apply_contributed_mcp_decision
from .test_guard_mcp_server_grants import _AuthorityStore, _layer
from .test_native_source_program import canonical_packs as canonical_packs
from .test_native_source_program import compiler as compiler

_ROOT: Final = Path(__file__).resolve().parents[1]
_SOURCE: Final = _ROOT / "contributions/mcp-servers/mcp.pixel-firewall.json"
_BINDING: Final = _ROOT / "contracts/extensions/trust/command.mcp-pixel-firewall.v1.json"
_CATALOG_ID: Final = "command.mcp-pixel-firewall"
_SERVER_NAME: Final = "browser"
# The command line that starts pixel-firewall 0.1.0 in front of Playwright MCP.
_LAUNCH_ARGS: Final = ("-y", "pixel-firewall", "mcp")
# Tools that act on pages, run code, expose request details, or can write files.
_REVIEW_TOOLS: Final = (
    "browser_navigate",
    "browser_tabs",
    "browser_click",
    "browser_type",
    "browser_fill_form",
    "browser_press_key",
    "browser_select_option",
    "browser_drag",
    "browser_drop",
    "browser_file_upload",
    "browser_handle_dialog",
    "browser_evaluate",
    "browser_run_code_unsafe",
    "browser_network_request",
    "browser_take_screenshot",
    "browser_snapshot",
    "browser_find",
    "browser_console_messages",
    "browser_network_requests",
)
# Remaining browser tools keep Guard's usual handling.
_INHERIT_TOOLS: Final = (
    "browser_wait_for",
    "browser_navigate_back",
    "browser_hover",
    "browser_resize",
    "browser_emulate_media",
    "browser_close",
)


@pytest.fixture(autouse=True)
def _pixel_firewall_catalog(mcp_policy_delivery, monkeypatch: pytest.MonkeyPatch) -> None:
    """Admit this contribution through the shared installed-pack fixture."""
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})


def _payload() -> dict[str, object]:
    payload = json.loads(_SOURCE.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _identity():
    return build_mcp_server_identity(config_path=".mcp.json", command="npx", args=_LAUNCH_ARGS, transport="stdio")


def _artifact(tool_name: str) -> GuardArtifact:
    return build_tool_call_artifact(
        harness="codex",
        server_name=_SERVER_NAME,
        tool_name=tool_name,
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=_identity(),
    )


def _local_admin_enabled() -> _AuthorityStore:
    return _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, _CATALOG_ID, ControlState.ENABLED),))


def test_source_is_an_external_opt_in_package_launcher_with_its_binding() -> None:
    payload = _payload()
    validate_mcp_contribution(payload, filename=_SOURCE.name)
    assert payload["id"] == "mcp.pixel-firewall"
    assert (payload["trustClass"], payload["activation"]) == ("external", "opt-in")
    assert payload["launch"] == {"kind": "package-launcher", "command": "npx", "package": "pixel-firewall"}
    binding = json.loads(_BINDING.read_text(encoding="utf-8"))
    assert binding == {
        "extension": _CATALOG_ID,
        "schemaVersion": "guard.extension-trust-binding.v1",
        "trustClass": "external",
    }


def test_identity_starts_the_package_through_npx() -> None:
    identity = _identity()
    assert identity.command == "npx"
    assert identity.package_name == "pixel-firewall"


def test_catalog_is_external_and_off(canonical_packs) -> None:
    reader, release = canonical_packs
    registry = GeneratedCommandCatalog(tuple(_extension(row) for _, _, row in catalog_rows(reader, release)))
    extension = registry.get(_CATALOG_ID)
    assert extension is not None
    payload = extension.to_dict()
    assert payload["enabled"] is False
    assert payload["trust_class"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["mcp_launch"] == {"kind": "package-launcher", "command": "npx", "package": "pixel-firewall"}


def test_declares_exactly_the_reviewed_tools_and_an_unknown_fallback() -> None:
    """Pin every declared tool to its state, so a new tool cannot be added without a review."""
    declared = {tool["name"]: tool["state"] for tool in _payload()["tools"]}
    expected = {
        **{name: "review" for name in _REVIEW_TOOLS},
        **{name: "inherit" for name in _INHERIT_TOOLS},
        "other": "review",
    }
    assert declared == expected


def test_review_tools_review_and_inherit_tools_inherit_and_unknown_tools_review() -> None:
    payload = _payload()
    for tool_name in _REVIEW_TOOLS:
        assert mcp_tool_state(payload, tool_name) == "review"
    for tool_name in _INHERIT_TOOLS:
        assert mcp_tool_state(payload, tool_name) == "inherit"
    # The "other" entry is the fallback for tools this list does not name, so they also need review.
    assert mcp_tool_state(payload, "unknown_future_tool") == "review"


def test_inert_until_local_admin_enables_the_contribution() -> None:
    for tool_name in ("browser_evaluate", "browser_snapshot"):
        assert apply_contributed_mcp_decision(_AuthorityStore(), _artifact(tool_name), "allow") is None


def test_local_enable_reviews_browser_evaluate_and_snapshot_but_leaves_wait_for_alone() -> None:
    store = _local_admin_enabled()
    decision = apply_contributed_mcp_decision(store, _artifact("browser_evaluate"), "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")
    snapshot = apply_contributed_mcp_decision(store, _artifact("browser_snapshot"), "allow")
    assert snapshot is not None
    assert snapshot[:2] == ("review", "catalog-mcp-extension")
    assert apply_contributed_mcp_decision(store, _artifact("browser_wait_for"), "allow") is None


@pytest.mark.parametrize("tool_name", ("browser_evaluate", "browser_snapshot"))
def test_block_is_never_relaxed_after_local_enable(tool_name: str) -> None:
    """A block from the current policy may stay a block, but the contribution must not turn it into a review."""
    decision = apply_contributed_mcp_decision(_local_admin_enabled(), _artifact(tool_name), "block")
    assert decision is None or decision[0] == "block"
    engaged = apply_contributed_mcp_decision(_local_admin_enabled(), _artifact(tool_name), "allow")
    assert engaged is not None
    assert engaged[:2] == ("review", "catalog-mcp-extension")
