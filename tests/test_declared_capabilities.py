import json
from pathlib import Path

from codex_plugin_scanner.capabilities import extract_declared_capabilities
from codex_plugin_scanner.ecosystems.types import Ecosystem, NormalizedPackage
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.scanner import scan_plugin


def _package(manifest: dict[str, object]) -> NormalizedPackage:
    return NormalizedPackage(
        ecosystem=Ecosystem.MCP,
        package_kind="mcp-server",
        root_path=Path("."),
        components={"tools": ("search",), "skills": ("SKILL.md",)},
        raw_manifest=manifest,
    )


def test_extracts_bounded_capabilities_without_secret_values() -> None:
    capabilities = extract_declared_capabilities(
        (
            _package(
                {
                    "tools": {"search": {}, "write": {}},
                    "resources": ["docs"],
                    "env": {"API_TOKEN": "live-secret", "HOME": r"C:\Profiles\alice\project"},
                    "remotes": [{"url": "https://Example.test/mcp?token=secret"}],
                    "permissions": ["calendar.read"],
                    "sideEffects": ["writes_files"],
                }
            ),
        )
    )

    assert "tools:search" in capabilities
    assert "tools:write" in capabilities
    assert "resources:docs" in capabilities
    assert "environment_keys:HOME" in capabilities
    assert "network_destinations:https://example.test/mcp" in capabilities
    assert "account_scopes:calendar.read" in capabilities
    assert "side_effects:writes_files" in capabilities
    assert all("live-secret" not in item for item in capabilities)
    assert all("alice" not in item for item in capabilities)


def test_extracts_capability_flags_and_is_deterministic() -> None:
    package = _package({"capabilities": {"tools": {}, "prompts": True}, "command": "node server.js"})

    first = extract_declared_capabilities((package,))
    second = extract_declared_capabilities((package,))

    assert first == second
    assert "capability:tools" in first
    assert "capability:prompts" in first
    assert "commands:node" in first


def test_scanner_carries_declared_mcp_capabilities_into_result(tmp_path: Path) -> None:
    (tmp_path / "server.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "demo": {
                        "command": "node server.js",
                        "env": {"DEMO_MODE": "1"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))

    assert "commands:node" in result.declared_capabilities
    assert "environment_keys:DEMO_MODE" in result.declared_capabilities
