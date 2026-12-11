"""Scanner coverage for portable Agent Plugins packages."""

import json
from pathlib import Path

from codex_plugin_scanner.ecosystems.detect import detect_packages
from codex_plugin_scanner.ecosystems.types import Ecosystem
from codex_plugin_scanner.guard.plugin_kit import cli as plugin_kit
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.scanner import scan_plugin
from codex_plugin_scanner.universal_result import build_universal_result

SCHEMA = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json"
OPTIONS = ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off")


def _write_plugin(root: Path, **fields: object) -> None:
    root.mkdir(parents=True, exist_ok=True)
    manifest = {"$schema": SCHEMA, "name": "trail-guide", "description": "Read public trail maps.", **fields}
    (root / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")


def test_detects_portable_plugins_without_claiming_unrelated_plugin_json(tmp_path):
    _write_plugin(tmp_path / "trail-guide")
    unrelated = tmp_path / "editor-plugin"
    unrelated.mkdir()
    (unrelated / "plugin.json").write_text('{"name":"editor-plugin"}', encoding="utf-8")

    packages = detect_packages(tmp_path)

    assert [(package.ecosystem, package.root_path) for package in packages] == [
        (Ecosystem.AGENT_PLUGINS, tmp_path / "trail-guide")
    ]


def test_portable_manifest_and_codex_compatibility_manifest_are_detected(tmp_path):
    _write_plugin(tmp_path)
    compatibility = tmp_path / ".codex-plugin"
    compatibility.mkdir()
    (compatibility / "plugin.json").write_text('{"name":"trail-guide","version":"1.2.0"}', encoding="utf-8")

    assert [package.ecosystem for package in detect_packages(tmp_path)] == [Ecosystem.AGENT_PLUGINS, Ecosystem.CODEX]
    assert [package.ecosystem for package in detect_packages(tmp_path, Ecosystem.CODEX)] == [Ecosystem.CODEX]


def test_portable_manifest_only_absorbs_components_at_spec_locations(tmp_path):
    _write_plugin(tmp_path)
    nested_mcp = tmp_path / "tools"
    nested_mcp.mkdir()
    mcp = '{"mcpServers":{"trails":{"type":"streamable-http","url":"https://example.test/mcp"}}}'
    for directory in (tmp_path, nested_mcp):
        (directory / "mcp.json").write_text(mcp, encoding="utf-8")
    nested_skill = tmp_path / "examples" / "trail-guide"
    for skill in (tmp_path / "skills" / "trail-guide", nested_skill):
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text(
            "---\nname: trail-guide\ndescription: Read trail maps.\n---\n",
            encoding="utf-8",
        )

    assert {(package.ecosystem, package.root_path) for package in detect_packages(tmp_path)} == {
        (Ecosystem.AGENT_PLUGINS, tmp_path),
        (Ecosystem.MCP, nested_mcp),
        (Ecosystem.SKILL, nested_skill),
    }


def test_scans_portable_components_and_reuses_spec_check(tmp_path, monkeypatch):
    _write_plugin(tmp_path, version="1.2.0")
    skill = tmp_path / "skills" / "trail-guide"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: trail-guide\ndescription: Read trail maps.\nallowed-tools: Read Grep\n---\n",
        encoding="utf-8",
    )
    (tmp_path / "mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "trails": {"type": "streamable-http", "url": "https://example.test/mcp?area=north"},
                    "maps": {"type": "stdio", "command": "./bin/maps", "env": {"DEMO_MODE": "sample-value"}},
                }
            }
        ),
        encoding="utf-8",
    )
    requests = []

    def conformance(request):
        requests.append(request)
        return {"passed": True, "diagnostics": []}

    monkeypatch.setattr(plugin_kit, "kit_request", conformance)
    result = scan_plugin(tmp_path, OPTIONS)

    assert result.ecosystems == ("agent-plugins",)
    assert result.packages[0].name == "trail-guide"
    assert result.packages[0].version == "1.2.0"
    assert result.packages[0].components == ("mcp_files", "skills")
    expected = {
        "commands:./bin/maps",
        "environment_keys:DEMO_MODE",
        "network_destinations:https://example.test",
        "tools:Read",
        "tools:Grep",
    }
    assert expected <= set(result.packages[0].declared_capabilities)
    assert expected <= set(result.declared_capabilities)
    assert all("sample-value" not in item and "area=north" not in item for item in result.declared_capabilities)
    assert requests == [{"command": "conformance", "root": str(tmp_path.resolve()), "spec": "agent-plugins-1.0"}]
    assert result.integrations[0].status == "completed"
    assert result.integrations[0].metadata["conformant"] == "true"
    assert not any(finding.rule_id == "PLUGIN_JSON_MISSING" for finding in result.findings)


def test_wrong_plugin_spec_has_a_redacted_conformance_finding(tmp_path, monkeypatch):
    _write_plugin(tmp_path / "nested", **{"$schema": SCHEMA.replace("1.0.0", "2.0.0")})
    monkeypatch.setattr(
        plugin_kit,
        "kit_request",
        lambda _: {
            "passed": False,
            "diagnostics": [
                {
                    "code": "spec_version_unsupported",
                    "level": "error",
                    "section": "5.2",
                    "path": "plugin.json",
                    "message": "Contents supplied by the package",
                }
            ],
        },
    )

    result = scan_plugin(tmp_path, OPTIONS)

    finding = next(
        finding for finding in result.findings if finding.rule_id == "AGENT_PLUGINS_SPEC_VERSION_UNSUPPORTED"
    )
    assert finding.file_path == str(Path("nested") / "plugin.json")
    assert "Contents supplied by the package" not in finding.description
    assert result.integrations[0].status == "completed"
    assert result.integrations[0].metadata["conformant"] == "false"


def test_missing_native_validator_is_a_universal_coverage_gap(tmp_path, monkeypatch):
    _write_plugin(tmp_path)

    def unavailable(_):
        raise plugin_kit.PluginKitNativeError("unavailable")

    monkeypatch.setattr(plugin_kit, "kit_request", unavailable)
    result = scan_plugin(tmp_path, OPTIONS)
    receipt = build_universal_result(
        result,
        profile="default",
        policy_pass=True,
        verify_pass=True,
        raw_score=result.score,
        effective_score=result.score,
    )

    assert [(gap["name"], gap["status"]) for gap in receipt["coverage"]["analyzerGaps"]] == [
        ("agent-plugins-conformance:1", "unavailable")
    ]
