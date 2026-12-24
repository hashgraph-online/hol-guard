"""battle.training's externally contributed hosted MCP policy stays opt-in and tightening-only."""

from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator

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
