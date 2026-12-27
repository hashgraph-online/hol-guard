"""The Health Vietnam MCP contribution stays opt-in and reviews sensitive inputs."""

from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator

from codex_plugin_scanner.guard.mcp_tool_calls import build_tool_call_artifact
from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlState
from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity
from codex_plugin_scanner.guard.runtime.mcp_server_contribution import validate_mcp_contribution

from .local_cli_native_fixture import native_local_cli_grant_resident  # noqa: F401
from .mcp_contribution_client import mcp_tool_state
from .mcp_extension_driver import apply_contributed_mcp_decision
from .test_guard_mcp_server_grants import _AuthorityStore, _layer

_ROOT = Path(__file__).resolve().parents[1]
_MANIFEST = _ROOT / "contributions/mcp-servers/mcp.health-vietnam.json"
_SCHEMA = _ROOT / "contracts/mcp-servers/contribution.v1.schema.json"
_CATALOG_ID = "command.mcp-health-vietnam"
_ENDPOINT = "https://healthvietnam.com/mcp"

_CATALOG_LOOKUPS = (
    "search_medical_guides",
    "get_medical_knowledge_graph",
    "search_medical_hubs",
    "list_health_topics",
    "recommend_clinical_tools",
    "get_clinical_methodology",
    "get_health_quiz_methodology",
    "search_healthcare_jobs",
    "get_career_knowledge_graph",
)
_REVIEWED_TOOLS = (
    "calculate_health_metric",
    "calculate_vn_salary_benefits",
    "search_medical_directory",
)


def test_health_vietnam_mcp_profile_schema_and_policy() -> None:
    payload = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    schema = json.loads(_SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(payload)
    validate_mcp_contribution(payload)

    assert payload["id"] == "mcp.health-vietnam"
    assert payload["trustClass"] == "external"
    assert payload["activation"] == "opt-in"
    assert payload["launch"] == {
        "kind": "remote-http",
        "url": _ENDPOINT,
        "serverNames": ["health-vietnam", "healthvietnam"],
    }

    declared = {tool["name"]: tool["state"] for tool in payload["tools"]}
    assert "allow" not in declared.values()
    assert declared["other"] == "review"
    for tool_name in _CATALOG_LOOKUPS:
        assert declared[tool_name] == "inherit"
        assert mcp_tool_state(payload, tool_name) == "inherit"
    for tool_name in _REVIEWED_TOOLS:
        assert declared[tool_name] == "review"
        assert mcp_tool_state(payload, tool_name) == "review"
    assert mcp_tool_state(payload, "unlisted_future_tool") == "review"


def test_health_vietnam_review_and_unknown_tools_require_local_enable() -> None:
    identity = build_mcp_server_identity(
        config_path=".mcp.json",
        command=_ENDPOINT,
        args=(),
        transport="http",
    )

    def _artifact(tool_name: str):
        return build_tool_call_artifact(
            harness="codex",
            server_name="health-vietnam",
            tool_name=tool_name,
            source_scope="project",
            config_path=".mcp.json",
            transport="http",
            server_identity=identity,
        )

    static_lookup = _artifact("search_medical_guides")
    reviewed_tools = tuple(_artifact(tool_name) for tool_name in (*_REVIEWED_TOOLS, "unlisted_future_tool"))
    cloud_only = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, _CATALOG_ID, ControlState.ENABLED),))
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, _CATALOG_ID, ControlState.ENABLED),))
    assert apply_contributed_mcp_decision(enabled, static_lookup, "allow") is None
    for reviewed in reviewed_tools:
        assert apply_contributed_mcp_decision(_AuthorityStore(), reviewed, "allow") is None
        assert apply_contributed_mcp_decision(cloud_only, reviewed, "allow") is None
        decision = apply_contributed_mcp_decision(enabled, reviewed, "allow")
        assert decision is not None
        assert decision[:2] == ("review", "catalog-mcp-extension")
