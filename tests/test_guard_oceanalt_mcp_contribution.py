"""OceanAlt's hosted MCP contribution stays external, opt-in and tightening-only."""

import json
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "contributions/mcp-servers/mcp.oceanalt.json"
SCHEMA = ROOT / "contracts/mcp-servers/contribution.v1.schema.json"
TRUST = ROOT / "contracts/extensions/trust/command.mcp-oceanalt.v1.json"


def test_oceanalt_mcp_profile_schema_and_policy() -> None:
    profile = json.loads(PROFILE.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(profile)
    assert profile["id"] == "mcp.oceanalt"
    assert profile["launch"] == {
        "kind": "remote-http",
        "url": "https://oceanalt.com/api/mcp",
        "serverNames": ["oceanalt"],
    }
    assert profile["trustClass"] == "external"
    assert profile["activation"] == "opt-in"
    tools = {tool["name"]: tool["state"] for tool in profile["tools"]}
    for name in ("check_payment_request", "attest_control_baseline", "other"):
        assert tools[name] == "review"
    for name in (
        "payment_decision",
        "screen_address",
        "screen_endpoint",
        "counterparty_control_baseline",
        "baseline_controls",
        "resolve_agent_identity",
        "recent_flagged",
        "verify_payment_requirements",
        "check_calldata_intent",
        "payee_decide",
        "evidence_bundle",
    ):
        assert tools[name] == "inherit"
    assert "allow" not in tools.values()
    assert "block" not in tools.values()


def test_oceanalt_mcp_trust_binding_is_external() -> None:
    binding = json.loads(TRUST.read_text(encoding="utf-8"))
    assert binding == {
        "extension": "command.mcp-oceanalt",
        "schemaVersion": "guard.extension-trust-binding.v1",
        "trustClass": "external",
    }
