"""CredLoop stdio policy for reference lookups and approved app changes."""

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlState
from codex_plugin_scanner.guard.runtime.local_cli_commands import LocalCliCommand
from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity
from codex_plugin_scanner.guard.runtime.mcp_server_contribution import validate_mcp_contribution
from codex_plugin_scanner.guard.store import GuardStore
from tests.legacy_mcp_driver.legacy_tool_calls import build_tool_call_artifact

from . import mcp_policy_catalog_fixture
from .local_cli_native_fixture import native_local_cli_grant_resident  # noqa: F401
from .mcp_extension_driver import apply_contributed_mcp_decision, apply_local_mcp_extension_decision
from .test_guard_local_mcp_grants import _enroll
from .test_guard_mcp_server_grants import _AuthorityStore, _layer

_CATALOG_ID = "command.mcp-credloop"
_INHERIT = ("classify_reference", "cloak_lookup_reference", "cloak_vault_status")
_REVIEW = ("cloak_install_consumer", "cloak_verify_consumer")


def test_credloop_inventory() -> None:
    path = Path(__file__).resolve().parents[1] / "contributions/mcp-servers/mcp.credloop.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=path.name)
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {"kind": "direct-command", "command": "credloop"}
    assert {row["name"]: row["state"] for row in payload["tools"]} == {
        **dict.fromkeys(_INHERIT, "inherit"),
        **dict.fromkeys((*_REVIEW, "other"), "review"),
    }


def _call(name: str):
    identity = build_mcp_server_identity(config_path=".mcp.json", command="credloop", args=("mcp",), transport="stdio")
    artifact = build_tool_call_artifact(
        harness="codex",
        server_name="credloop",
        tool_name=name,
        source_scope="project",
        config_path=".mcp.json",
        transport="stdio",
        server_identity=identity,
    )
    return identity, artifact


@pytest.fixture
def _catalog_delivery(mcp_policy_delivery, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})


@pytest.mark.usefixtures("_catalog_delivery")
def test_credloop_reviews_only_after_local_enablement() -> None:
    disabled = _AuthorityStore()
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, _CATALOG_ID, ControlState.ENABLED),))
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, _CATALOG_ID, ControlState.ENABLED),))
    for name in (*_INHERIT, *_REVIEW, "future_tool"):
        _, call = _call(name)
        assert apply_contributed_mcp_decision(disabled, call, "allow") is None
        assert apply_contributed_mcp_decision(cloud, call, "allow") is None
        assert apply_contributed_mcp_decision(enabled, call, "block") is None
        result = apply_contributed_mcp_decision(enabled, call, "allow")
        if name in _INHERIT:
            assert result is None
        else:
            assert result is not None
            assert result[:2] == ("review", "catalog-mcp-extension")


def test_credloop_device_block_precedes_review(tmp_path: Path) -> None:
    name = "cloak_install_consumer"
    identity, call = _call(name)
    store = GuardStore(tmp_path / "guard-home")
    _enroll(store, identity, states={name: "block"}, commands=(LocalCliCommand(name, name, name, name),))
    result = apply_local_mcp_extension_decision(store, call, "review")
    assert result is not None
    assert result[:2] == ("block", "local-mcp-extension")
