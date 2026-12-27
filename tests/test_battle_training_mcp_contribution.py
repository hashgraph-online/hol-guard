"""battle.training's externally contributed hosted MCP policy stays opt-in and tightening-only."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from .local_cli_native_fixture import native_local_cli_grant_resident  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "contributions/mcp-servers/mcp.battle-training.json"
SCHEMA = ROOT / "contracts/mcp-servers/contribution.v1.schema.json"
TRUST = ROOT / "contracts/extensions/trust/command.mcp-battle-training.v1.json"

PUBLIC_READ_TOOLS = (
    "get_started",
    "controller_api",
    "get_starter",
    "get_starter_sub",
    "get_rules",
    "get_bot",
    "get_ladder",
    "list_matches",
    "get_match",
    "list_ladders",
    "get_cup",
    "get_live",
)

REVIEWED_ACCOUNT_AND_WRITE_TOOLS = (
    "create_account",
    "whoami",
    "create_bot",
    "set_bot_x",
    "set_operator_x",
    "upload_version",
    "enrol_ladder",
    "set_payout_wallet",
    "scrimmage",
    "other",
)


def _normalized_tool_name(name: str) -> str:
    compact = "".join(ch.lower() if ch.isalnum() else "-" for ch in name.strip()).strip("-")
    return "-".join(part for part in compact.split("-") if part)


def test_battle_training_mcp_profile_schema_and_policy() -> None:
    profile = json.loads(PROFILE.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(profile)

    assert profile["id"] == "mcp.battle-training"
    assert profile["trustClass"] == "external"
    assert profile["activation"] == "opt-in"
    assert profile["launch"] == {
        "kind": "remote-http",
        "url": "https://api.battle.training/mcp",
        "serverNames": ["battle-training", "battle.training"],
    }

    raw_names = [tool["name"] for tool in profile["tools"]]
    norm_names = [_normalized_tool_name(n) for n in raw_names]
    assert len(norm_names) == len(set(norm_names)), "Normalized tool names must be unique"

    tools = {tool["name"]: tool["state"] for tool in profile["tools"]}
    assert set(tools) == set(PUBLIC_READ_TOOLS) | set(REVIEWED_ACCOUNT_AND_WRITE_TOOLS)
    for name in PUBLIC_READ_TOOLS:
        assert tools[name] == "inherit"
    for name in REVIEWED_ACCOUNT_AND_WRITE_TOOLS:
        assert tools[name] == "review"
    assert "allow" not in tools.values()
    assert "block" not in tools.values()

    assert TRUST.is_file(), "Committed external/opt-in trust binding is required"
    trust = json.loads(TRUST.read_text(encoding="utf-8"))
    assert trust == {
        "extension": "command.mcp-battle-training",
        "schemaVersion": "guard.extension-trust-binding.v1",
        "trustClass": "external",
    }


def test_battle_training_native_policy_only_strengthens_after_local_enable(
    mcp_policy_delivery, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlState
    from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity
    from codex_plugin_scanner.guard.runtime.mcp_server_contribution import validate_mcp_contribution
    from tests.legacy_mcp_driver.legacy_tool_calls import build_tool_call_artifact

    from . import mcp_policy_catalog_fixture
    from .mcp_extension_driver import apply_contributed_mcp_decision
    from .mcp_recorded_expectations import expected_decision
    from .test_guard_mcp_server_grants import _AuthorityStore, _layer

    monkeypatch.setattr(mcp_policy_catalog_fixture, "_DELIVERY", [mcp_policy_delivery])
    monkeypatch.setattr(mcp_policy_catalog_fixture, "_CATALOG_HOMES", {})
    payload = json.loads(PROFILE.read_text(encoding="utf-8"))
    validate_mcp_contribution(payload, filename=PROFILE.name)
    catalog_id = "command.mcp-battle-training"
    endpoint = "https://api.battle.training/mcp"

    def artifact(tool_name: str, *, url: str = endpoint, server_name: str = "custom-battle", transport: str = "http"):
        identity = build_mcp_server_identity(config_path=".mcp.json", command=url, args=(), transport=transport)
        return build_tool_call_artifact(
            harness="codex",
            server_name=server_name,
            tool_name=tool_name,
            source_scope="project",
            config_path=".mcp.json",
            transport=transport,
            server_identity=identity,
        )

    inert = _AuthorityStore()
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    # These calls only inspect the resident's synthetic policy decision. They
    # do not connect to the configured endpoint or execute a remote tool.
    reviewed = artifact("set_payout_wallet")
    assert apply_contributed_mcp_decision(inert, reviewed, "allow") is None
    assert apply_contributed_mcp_decision(cloud, reviewed, "allow") is None

    for name in (*REVIEWED_ACCOUNT_AND_WRITE_TOOLS, "unlisted_future_tool", "set-payout-wallet"):
        assert apply_contributed_mcp_decision(local, artifact(name), "allow") == expected_decision(
            "review", False, "allow"
        )
    for name in (*PUBLIC_READ_TOOLS, "get-bot"):
        assert apply_contributed_mcp_decision(local, artifact(name), "allow") is None
    for action in ("warn", "review", "require-reapproval", "block"):
        assert apply_contributed_mcp_decision(local, reviewed, action) == expected_decision("review", False, action)
        assert apply_contributed_mcp_decision(local, artifact("get_bot"), action) is None

    for wrong_url in ("https://example.com/mcp", "https://api.battle.training/other"):
        for server_name in ("battle-training", "custom-battle"):
            assert (
                apply_contributed_mcp_decision(
                    local, artifact("set_payout_wallet", url=wrong_url, server_name=server_name), "allow"
                )
                is None
            )
    assert apply_contributed_mcp_decision(
        local, artifact("unlisted_future_tool", transport="sse"), "allow"
    ) == expected_decision("review", False, "allow")
