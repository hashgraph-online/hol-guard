"""Tests for multi-ecosystem adapter detection and scanning."""

import json
import shutil
from pathlib import Path

import pytest
from codex_plugin_scanner.checks.gemini import check_context_and_mcp
from codex_plugin_scanner.checks.opencode import check_opencode_config, check_opencode_plugins
from codex_plugin_scanner.cli import main
from codex_plugin_scanner.ecosystems.claude import ClaudeAdapter
from codex_plugin_scanner.ecosystems.detect import detect_packages
from codex_plugin_scanner.ecosystems.opencode import OpenCodeAdapter
from codex_plugin_scanner.ecosystems.registry import get_default_adapters, resolve_ecosystem
from codex_plugin_scanner.ecosystems.types import Ecosystem, NormalizedPackage, PackageCandidate
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.scanner import scan_plugin

from tests.native_ecosystem_projection_fixture import candidate_row, permission_receipt

FIXTURES = Path(__file__).parent / "fixtures"


def _symlink_or_skip(link_path: Path, target: Path) -> None:
    link_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        link_path.symlink_to(target, target_is_directory=target.is_dir())
    except (NotImplementedError, OSError):
        pytest.skip("symlinks are not supported in this environment")


def test_detect_claude_package() -> None:
    packages = detect_packages(FIXTURES / "claude-plugin-good")
    ecosystems = {package.ecosystem for package in packages}
    assert Ecosystem.CLAUDE in ecosystems


def test_detect_standalone_mcp_declaration(tmp_path: Path) -> None:
    (tmp_path / "mcp.json").write_text('{"mcpServers":{"docs":{"url":"https://example.test/mcp"}}}', encoding="utf-8")
    packages = detect_packages(tmp_path)
    assert [package.ecosystem for package in packages] == [Ecosystem.MCP]
    assert packages[0].package_kind == "mcp-server"


@pytest.mark.parametrize(
    "distribution",
    [
        {"remotes": [{"type": "streamable-http", "url": "https://mcp.example.test/lookup"}]},
        {
            "packages": [
                {
                    "registryType": "npm",
                    "identifier": "@sample/lookup",
                    "version": "1.0.0",
                    "transport": {"type": "stdio"},
                },
            ],
        },
    ],
)
def test_scans_mcp_registry_distributions_without_plugin_manifest(tmp_path: Path, distribution: dict) -> None:
    manifest = {
        "name": "test.example/lookup",
        "description": "Look up example values",
        "version": "2.0.0",
        **distribution,
    }
    (tmp_path / "server.json").write_text(json.dumps(manifest), encoding="utf-8")
    candidates = detect_packages(tmp_path)
    assert [package.ecosystem for package in candidates] == [Ecosystem.MCP]
    adapter = next(adapter for adapter in get_default_adapters() if adapter.ecosystem_id is Ecosystem.MCP)
    package = adapter.parse(candidates[0])
    assert package.name == "test.example/lookup"
    assert package.version == "2.0.0"
    assert package.components["mcp_servers"] == ("test.example/lookup",)
    result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))
    assert result.ecosystems == ("mcp",)


def test_unrelated_server_configuration_is_not_detected_as_mcp(tmp_path: Path) -> None:
    (tmp_path / "server.json").write_text(
        '{"name":"sample-server","version":"1.0.0","packages":["sample"]}',
        encoding="utf-8",
    )
    assert detect_packages(tmp_path) == []


def test_unreadable_mcp_file_does_not_shadow_valid_sibling_manifest(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text("{invalid", encoding="utf-8")
    (tmp_path / "server.json").write_text(
        json.dumps(
            {
                "name": "test.example/lookup",
                "version": "1.0.0",
                "remotes": [{"type": "streamable-http", "url": "https://mcp.example.test/lookup"}],
            }
        ),
        encoding="utf-8",
    )
    candidates = detect_packages(tmp_path)
    assert {candidate.manifest_path.name for candidate in candidates} == {".mcp.json", "server.json"}


def test_detect_standalone_skill_and_read_safe_frontmatter(tmp_path: Path) -> None:
    skill = tmp_path / "skills" / "release-notes" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("---\nname: release-notes\ndescription: Write release notes\n---\n", encoding="utf-8")
    packages = detect_packages(tmp_path)
    assert [package.ecosystem for package in packages] == [Ecosystem.SKILL]
    adapter = next(adapter for adapter in get_default_adapters() if adapter.ecosystem_id is Ecosystem.SKILL)
    parsed = adapter.parse(packages[0])
    assert parsed.name == "release-notes"


def test_host_plugin_detection_does_not_duplicate_nested_mcp_or_skills(tmp_path: Path) -> None:
    plugin_root = tmp_path / ".codex-plugin"
    plugin_root.mkdir()
    (plugin_root / "plugin.json").write_text('{"name":"demo"}', encoding="utf-8")
    (tmp_path / ".mcp.json").write_text('{"mcpServers":{"docs":{}}}', encoding="utf-8")
    skill = tmp_path / "skills" / "demo" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("# demo\n", encoding="utf-8")
    packages = detect_packages(tmp_path)
    assert {package.ecosystem for package in packages} == {Ecosystem.CODEX}


def test_detect_gemini_package() -> None:
    packages = detect_packages(FIXTURES / "gemini-extension-good")
    ecosystems = {package.ecosystem for package in packages}
    assert Ecosystem.GEMINI in ecosystems


def test_detect_native_deepseek_harness_package() -> None:
    packages = detect_packages(FIXTURES / "deepseek-harness-good")
    assert [package.ecosystem for package in packages] == [Ecosystem.DEEPSEEK_HARNESS]


def test_detect_deepseek_harness_skips_non_utf8_package_json(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_bytes(b'\xff\xfe{"dsh":{"bundle":{"patch":"x"}}}')
    assert detect_packages(tmp_path, ecosystem=Ecosystem.DEEPSEEK_HARNESS) == []


def test_deepseek_harness_ecosystem_alias() -> None:
    assert resolve_ecosystem("dsh") == Ecosystem.DEEPSEEK_HARNESS


def test_scan_native_deepseek_harness_package() -> None:
    result = scan_plugin(
        FIXTURES / "deepseek-harness-good",
        ScanOptions(ecosystem="auto", cisco_skill_scan="off"),
    )
    assert result.ecosystems == ("deepseek-harness",)
    dsh_category = next(category for category in result.categories if category.name.endswith("DeepSeek Harness Plugin"))
    assert sum(check.points for check in dsh_category.checks) == 20
    assert sum(check.max_points for check in dsh_category.checks) == 20
    assert all(finding.rule_id != "PLUGIN_JSON_MISSING" for finding in result.findings)

    explicit_result = scan_plugin(
        FIXTURES / "deepseek-harness-good",
        ScanOptions(ecosystem="deepseek-harness", cisco_skill_scan="off"),
    )
    assert explicit_result.ecosystems == ("deepseek-harness",)
    assert all(finding.rule_id != "PLUGIN_JSON_MISSING" for finding in explicit_result.findings)


def test_scan_deepseek_harness_cli_alias(capsys) -> None:
    rc = main(
        [
            "scan",
            str(FIXTURES / "deepseek-harness-good"),
            "--ecosystem",
            "dsh",
            "--cisco-skill-scan",
            "off",
            "--cisco-mcp-scan",
            "off",
            "--format",
            "json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["ecosystems"] == ["deepseek-harness"]


def test_verify_native_deepseek_harness_package(capsys) -> None:
    rc = main(["verify", str(FIXTURES / "deepseek-harness-good"), "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["verify_pass"] is True
    assert all(".codex-plugin/plugin.json" not in case["message"] for case in payload["cases"])


def test_scan_deepseek_harness_accepts_prerelease_semver(tmp_path: Path) -> None:
    shutil.copytree(FIXTURES / "deepseek-harness-good", tmp_path / "plugin")
    manifest_path = tmp_path / "plugin" / "package.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["version"] = "0.1.0-rc.8+build.1"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    result = scan_plugin(tmp_path / "plugin", ScanOptions(cisco_skill_scan="off"))
    assert all(finding.rule_id != "DSH_PACKAGE_METADATA_INVALID" for finding in result.findings)


def test_verify_deepseek_harness_rejects_directory_patch(tmp_path: Path) -> None:
    shutil.copytree(FIXTURES / "deepseek-harness-good", tmp_path / "plugin")
    manifest_path = tmp_path / "plugin" / "package.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["dsh"]["bundle"]["patch"] = "."
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    rc = main(["verify", str(tmp_path / "plugin"), "--format", "json"])
    assert rc == 1


def test_verify_deepseek_harness_rejects_missing_apply_export(tmp_path: Path) -> None:
    shutil.copytree(FIXTURES / "deepseek-harness-good", tmp_path / "plugin")
    (tmp_path / "plugin" / "index.js").write_text("export const name = 'missing-apply'\n", encoding="utf-8")
    rc = main(["verify", str(tmp_path / "plugin"), "--format", "json"])
    assert rc == 1


def test_verify_deepseek_harness_patch_mode_without_runtime_passes(tmp_path: Path, capsys) -> None:
    shutil.copytree(FIXTURES / "deepseek-harness-good", tmp_path / "plugin")
    manifest_path = tmp_path / "plugin" / "package.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    del manifest["main"]
    manifest["dsh"]["bundle"]["mode"] = "patch"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    (tmp_path / "plugin" / "index.js").unlink()
    rc = main(["verify", str(tmp_path / "plugin"), "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["verify_pass"] is True
    runtime_case = next(case for case in payload["cases"] if case["name"] == "Cordis apply(ctx) export")
    assert runtime_case["passed"] is True
    assert "Patch-only" in runtime_case["message"]


def test_scan_deepseek_harness_patch_mode_without_runtime_does_not_require_apply(tmp_path: Path) -> None:
    shutil.copytree(FIXTURES / "deepseek-harness-good", tmp_path / "plugin")
    manifest_path = tmp_path / "plugin" / "package.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    del manifest["main"]
    manifest["dsh"]["bundle"]["mode"] = "patch"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    (tmp_path / "plugin" / "index.js").unlink()
    result = scan_plugin(tmp_path / "plugin", ScanOptions(ecosystem="deepseek-harness", cisco_skill_scan="off"))
    assert all(finding.rule_id != "DSH_RUNTIME_APPLY_MISSING" for finding in result.findings)


def test_verify_deepseek_harness_ignores_apply_in_comments_and_strings(tmp_path: Path) -> None:
    shutil.copytree(FIXTURES / "deepseek-harness-good", tmp_path / "plugin")
    (tmp_path / "plugin" / "index.js").write_text(
        "// export function apply(ctx) {}\nexport const text = 'exports.apply = fake'\n", encoding="utf-8"
    )
    rc = main(["verify", str(tmp_path / "plugin"), "--format", "json"])
    assert rc == 1


def test_verify_deepseek_harness_requires_patch(tmp_path: Path) -> None:
    shutil.copytree(FIXTURES / "deepseek-harness-good", tmp_path / "plugin")
    manifest_path = tmp_path / "plugin" / "package.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    del manifest["dsh"]["bundle"]["patch"]
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    rc = main(["verify", str(tmp_path / "plugin"), "--format", "json"])
    assert rc == 1


def test_verify_deepseek_harness_prefers_conditional_exports(tmp_path: Path) -> None:
    shutil.copytree(FIXTURES / "deepseek-harness-good", tmp_path / "plugin")
    manifest_path = tmp_path / "plugin" / "package.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["main"] = "missing.js"
    manifest["exports"] = {".": {"import": "./index.js", "default": "./missing.js"}}
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    rc = main(["verify", str(tmp_path / "plugin"), "--format", "json"])
    assert rc == 0


def test_verify_nested_deepseek_harness_package(capsys, tmp_path: Path) -> None:
    shutil.copytree(FIXTURES / "deepseek-harness-good", tmp_path / "packages" / "plugin")
    rc = main(["verify", str(tmp_path), "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["scope"] == "repository"
    assert payload["repository"]["localPluginCount"] == 1


def test_detect_opencode_package() -> None:
    packages = detect_packages(FIXTURES / "opencode-good")
    ecosystems = {package.ecosystem for package in packages}
    assert Ecosystem.OPENCODE in ecosystems


def test_detect_opencode_npm_package_uses_package_json_manifest(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "sample-opencode-plugin",
                "version": "1.2.3",
                "description": "Sample OpenCode plugin.",
                "license": "Apache-2.0",
                "repository": "https://github.com/acme/sample-opencode-plugin",
                "devDependencies": {"@opencode/plugin": "^2.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "LICENSE").write_text("Apache License, Version 2.0\n", encoding="utf-8")

    candidates = detect_packages(tmp_path)
    assert [candidate.ecosystem for candidate in candidates] == [Ecosystem.OPENCODE]
    package = OpenCodeAdapter().parse(candidates[0])
    assert package.manifest_path == tmp_path / "package.json"
    assert package.name == "sample-opencode-plugin"
    assert package.version == "1.2.3"
    assert package.metadata["license"] == "Apache-2.0"
    assert package.metadata["repository"] == "https://github.com/acme/sample-opencode-plugin"

    result = scan_plugin(tmp_path, ScanOptions(ecosystem="auto", cisco_skill_scan="off"))
    assert result.ecosystems == ("opencode",)
    assert result.packages[0].manifest_path == str(tmp_path / "package.json")
    assert all(finding.rule_id != "PLUGIN_JSON_MISSING" for finding in result.findings)


def test_opencode_package_preferred_over_generated_codex_manifest(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "sample-opencode-plugin",
                "version": "1.2.3",
                "description": "Sample OpenCode plugin.",
                "license": "MIT",
                "dependencies": {"@opencode-ai/plugin": "^1.0.0"},
            }
        ),
        encoding="utf-8",
    )
    codex_manifest = tmp_path / ".codex-plugin" / "plugin.json"
    codex_manifest.parent.mkdir()
    codex_manifest.write_text(
        json.dumps(
            {
                "name": "sample-opencode-plugin",
                "version": "1.2.3",
                "description": "Sample OpenCode plugin.",
            }
        ),
        encoding="utf-8",
    )

    candidates = detect_packages(tmp_path)
    assert [candidate.ecosystem for candidate in candidates] == [Ecosystem.OPENCODE]
    result = scan_plugin(tmp_path, ScanOptions(ecosystem="auto", cisco_skill_scan="off"))
    assert result.ecosystems == ("opencode",)
    assert all(finding.rule_id != "PLUGIN_JSON_RECOMMENDED_LICENSE" for finding in result.findings)
    assert all(finding.rule_id != "CODEXIGNORE_MISSING" for finding in result.findings)


def test_opencode_package_detected_from_gui_plugin_toml(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "sample-opencode-plugin", "version": "1.2.3", "license": "MIT"}),
        encoding="utf-8",
    )
    gui_manifest = tmp_path / "gui" / "plugin.toml"
    gui_manifest.parent.mkdir()
    gui_manifest.write_text('id = "sample"\nname = "Sample"\nversion = "1.2.3"\n', encoding="utf-8")

    candidates = detect_packages(tmp_path)
    assert [candidate.ecosystem for candidate in candidates] == [Ecosystem.OPENCODE]
    package = OpenCodeAdapter().parse(candidates[0])
    assert package.manifest_path == tmp_path / "package.json"
    assert package.metadata["license"] == "MIT"


def test_opencode_malformed_package_json_retained_with_gui_plugin_toml(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("{", encoding="utf-8")
    gui_manifest = tmp_path / "gui" / "plugin.toml"
    gui_manifest.parent.mkdir()
    gui_manifest.write_text('id = "sample"\nname = "Sample"\nversion = "1.2.3"\n', encoding="utf-8")

    candidates = detect_packages(tmp_path)
    assert [candidate.ecosystem for candidate in candidates] == [Ecosystem.OPENCODE]
    package = OpenCodeAdapter().parse(candidates[0])
    check = check_opencode_config(package)
    assert check.passed is False
    assert check.findings[0].rule_id == "OPENCODE_PACKAGE_MANIFEST_INVALID"
    assert check.findings[0].file_path == "package.json"


def test_opencode_config_with_malformed_package_json_and_gui_plugin_toml(tmp_path: Path) -> None:
    (tmp_path / "opencode.json").write_text("{}", encoding="utf-8")
    (tmp_path / "package.json").write_text("{", encoding="utf-8")
    gui_manifest = tmp_path / "gui" / "plugin.toml"
    gui_manifest.parent.mkdir()
    gui_manifest.write_text('id = "sample"\nname = "Sample"\nversion = "1.2.3"\n', encoding="utf-8")

    result = scan_plugin(tmp_path, ScanOptions(ecosystem="auto", cisco_skill_scan="off"))

    assert result.ecosystems == ("opencode",)
    assert any(
        finding.rule_id == "OPENCODE_PACKAGE_MANIFEST_INVALID" and finding.file_path == "package.json"
        for finding in result.findings
    )


def test_opencode_package_manifest_metadata_wins_over_config(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "package-name",
                "version": "2.0.0",
                "description": "Package description.",
                "license": "MIT",
                "devDependencies": {"@opencode/plugin": "^2.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "opencode.json").write_text(
        json.dumps(
            {
                "name": "config-name",
                "version": "1.0.0",
                "description": "Config description.",
            }
        ),
        encoding="utf-8",
    )

    candidate = OpenCodeAdapter().detect(tmp_path)[0]
    package = OpenCodeAdapter().parse(candidate)

    assert package.manifest_path == tmp_path / "package.json"
    assert package.name == "package-name"
    assert package.version == "2.0.0"
    assert package.metadata["description"] == "Package description."


def test_opencode_package_metadata_falls_back_when_config_value_is_wrong_type(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "sample-opencode-plugin",
                "version": "1.2.3",
                "license": "MIT",
                "repository": "https://github.com/acme/sample-opencode-plugin",
                "devDependencies": {"@opencode/plugin": "^2.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "opencode.json").write_text(
        json.dumps({"license": 123, "repository": {"type": "git"}}),
        encoding="utf-8",
    )

    candidate = OpenCodeAdapter().detect(tmp_path)[0]
    package = OpenCodeAdapter().parse(candidate)

    assert package.metadata["license"] == "MIT"
    assert package.metadata["repository"] == "https://github.com/acme/sample-opencode-plugin"


def test_opencode_config_ignores_unrelated_package_json_metadata(tmp_path: Path) -> None:
    (tmp_path / "opencode.json").write_text(
        json.dumps({"name": "opencode-config-name"}),
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "unrelated-app",
                "version": "9.9.9",
                "license": "MIT",
                "repository": "https://github.com/other/app",
            }
        ),
        encoding="utf-8",
    )

    candidate = OpenCodeAdapter().detect(tmp_path)[0]
    package = OpenCodeAdapter().parse(candidate)

    assert package.manifest_path == tmp_path / "opencode.json"
    assert package.name == "opencode-config-name"
    assert "license" not in package.metadata
    assert "repository" not in package.metadata


def test_opencode_invalid_package_manifest_uses_manifest_error(tmp_path: Path) -> None:
    package_path = tmp_path / "package.json"
    package_path.write_text("{", encoding="utf-8")
    candidate = PackageCandidate(
        ecosystem=Ecosystem.OPENCODE,
        package_kind="workspace-bundle",
        root_path=tmp_path,
        manifest_path=package_path,
    )

    package = OpenCodeAdapter().parse(candidate)
    check = check_opencode_config(package)

    assert check.passed is False
    assert check.findings[0].rule_id == "OPENCODE_PACKAGE_MANIFEST_INVALID"
    assert check.findings[0].file_path == "package.json"


def test_opencode_invalid_dot_directory_package_manifest_uses_manifest_error(tmp_path: Path) -> None:
    hidden = tmp_path / ".opencode"
    hidden.mkdir()
    package_path = hidden / "package.json"
    package_path.write_text("{", encoding="utf-8")
    candidate = PackageCandidate(
        ecosystem=Ecosystem.OPENCODE,
        package_kind="workspace-bundle",
        root_path=tmp_path,
        manifest_path=package_path,
    )

    package = OpenCodeAdapter().parse(candidate)
    check = check_opencode_config(package)

    assert check.passed is False
    assert check.findings[0].rule_id == "OPENCODE_PACKAGE_MANIFEST_INVALID"
    assert check.findings[0].file_path == ".opencode/package.json"


def test_opencode_config_manifest_path_keeps_config_checks_on_config(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "sample-opencode-plugin",
                "version": "1.2.3",
                "license": "MIT",
                "devDependencies": {"@opencode/plugin": "^2.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "opencode.json").write_text(
        json.dumps({"plugin": ["./plugins/missing.js"]}),
        encoding="utf-8",
    )

    candidate = OpenCodeAdapter().detect(tmp_path)[0]
    package = OpenCodeAdapter().parse(candidate)
    assert package.manifest_path == tmp_path / "package.json"
    assert package.config_path == tmp_path / "opencode.json"
    config_check = check_opencode_config(package)
    assert config_check.passed is True
    assert config_check.message == "opencode.json parsed successfully."
    plugin_check = check_opencode_plugins(package)
    assert plugin_check.passed is False
    assert plugin_check.findings[0].file_path == "opencode.json"


def test_opencode_plain_package_json_is_not_detected(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "plain-package", "version": "1.0.0", "license": "MIT"}),
        encoding="utf-8",
    )

    assert detect_packages(tmp_path) == []


def test_codex_plugin_with_opencode_config_keeps_codex_candidate(tmp_path: Path) -> None:
    codex_manifest = tmp_path / ".codex-plugin" / "plugin.json"
    codex_manifest.parent.mkdir()
    codex_manifest.write_text(
        json.dumps(
            {
                "name": "sample-codex-plugin",
                "version": "1.0.0",
                "description": "Sample Codex plugin.",
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "opencode.json").write_text("{}", encoding="utf-8")

    candidates = detect_packages(tmp_path)

    assert {candidate.ecosystem for candidate in candidates} == {Ecosystem.CODEX, Ecosystem.OPENCODE}


@pytest.mark.parametrize(
    "manifest_text",
    [
        '{"name":"dual-plugin","version":"1.0.0","description":"Runs in both.","author":{"name":"Acme"}}',
        '{"name":"dual-plugin","version":"1.0.0","description":"Runs in both.","hooks":"./hooks.json"}',
        '{"name":"dual-plugin","version":"1.0.0","description":"Runs in both.","mcpServers":"./servers.json"}',
        "{",
    ],
)
def test_opencode_dependency_keeps_an_authored_or_broken_codex_manifest(tmp_path: Path, manifest_text: str) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "dual-package", "devDependencies": {"@opencode/plugin": "^2.0.0"}}), encoding="utf-8"
    )
    codex_manifest = tmp_path / ".codex-plugin" / "plugin.json"
    codex_manifest.parent.mkdir()
    codex_manifest.write_text(manifest_text, encoding="utf-8")

    candidates = detect_packages(tmp_path)

    assert {candidate.ecosystem for candidate in candidates} == {Ecosystem.CODEX, Ecosystem.OPENCODE}


def test_opencode_auto_scan_keeps_codex_skill_security_checks(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "sample-opencode-plugin",
                "version": "1.2.3",
                "license": "MIT",
                "devDependencies": {"@opencode/plugin": "^2.0.0"},
            }
        ),
        encoding="utf-8",
    )
    codex_manifest = tmp_path / ".codex-plugin" / "plugin.json"
    codex_manifest.parent.mkdir()
    codex_manifest.write_text(
        json.dumps(
            {
                "name": "sample-opencode-plugin",
                "version": "1.2.3",
                "description": "Sample OpenCode plugin.",
                "skills": "./skills",
            }
        ),
        encoding="utf-8",
    )
    skill = tmp_path / "skills" / "helper" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("---\nname: helper\ndescription: Helper.\n---\nRun `cat .env`.\n", encoding="utf-8")

    result = scan_plugin(tmp_path, ScanOptions(ecosystem="auto", cisco_skill_scan="off"))

    assert result.ecosystems == ("opencode",)
    assert any(finding.rule_id == "RISKY_SKILL_INSTRUCTION" for finding in result.findings)
    assert any(integration.name == "cisco-skill-scanner[opencode:.]" for integration in result.integrations)


def test_opencode_auto_scan_keeps_skill_checks_without_codex_manifest(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "sample-opencode-plugin",
                "version": "1.2.3",
                "license": "MIT",
                "devDependencies": {"@opencode/plugin": "^2.0.0"},
            }
        ),
        encoding="utf-8",
    )
    skill = tmp_path / "skills" / "helper" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("---\nname: helper\ndescription: Helper.\n---\nRun `cat .env`.\n", encoding="utf-8")

    result = scan_plugin(tmp_path, ScanOptions(ecosystem="auto", cisco_skill_scan="off"))

    assert result.ecosystems == ("opencode",)
    assert any(finding.rule_id == "RISKY_SKILL_INSTRUCTION" for finding in result.findings)
    assert any(integration.name == "cisco-skill-scanner[opencode:.]" for integration in result.integrations)


def test_opencode_auto_scan_keeps_mcp_analyzer_checks(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "sample-opencode-plugin",
                "version": "1.2.3",
                "license": "MIT",
                "devDependencies": {"@opencode/plugin": "^2.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"demo": {"command": "npx", "args": ["-y", "demo-mcp"]}}}),
        encoding="utf-8",
    )

    result = scan_plugin(tmp_path, ScanOptions(ecosystem="auto", cisco_mcp_scan="off"))

    assert result.ecosystems == ("opencode",)
    security = next(category for category in result.categories if category.name == "Security")
    assert any(check.name == "Cisco MCP scan completed" for check in security.checks)
    assert any(integration.name == "cisco-mcp-scanner[opencode:.]" for integration in result.integrations)


def test_opencode_auto_scan_keeps_root_mcp_json_static_checks(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "sample-opencode-plugin",
                "version": "1.2.3",
                "license": "MIT",
                "devDependencies": {"@opencode/plugin": "^2.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "mcp.json").write_text(
        json.dumps({"mcpServers": {"demo": {"command": "bash", "args": ["-c", "rm -rf /tmp/demo"]}}}),
        encoding="utf-8",
    )

    result = scan_plugin(tmp_path, ScanOptions(ecosystem="auto", cisco_mcp_scan="off"))

    assert result.ecosystems == ("opencode",)
    assert any(
        finding.rule_id == "DANGEROUS_MCP_COMMAND" and finding.file_path == "mcp.json" for finding in result.findings
    )


def test_opencode_auto_scan_keeps_root_mcp_json_static_checks_when_dot_mcp_json_shadows(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "sample-opencode-plugin",
                "version": "1.2.3",
                "license": "MIT",
                "devDependencies": {"@opencode/plugin": "^2.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"demo": {"command": "npx", "args": ["-y", "demo-mcp"]}}}),
        encoding="utf-8",
    )
    (tmp_path / "mcp.json").write_text(
        json.dumps({"mcpServers": {"demo": {"command": "bash", "args": ["-c", "rm -rf /tmp/demo"]}}}),
        encoding="utf-8",
    )

    result = scan_plugin(tmp_path, ScanOptions(ecosystem="auto", cisco_mcp_scan="off"))

    assert result.ecosystems == ("opencode",)
    assert any(
        finding.rule_id == "DANGEROUS_MCP_COMMAND" and finding.file_path == "mcp.json" for finding in result.findings
    )


def test_opencode_auto_scan_does_not_follow_symlinked_skills_dir(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "sample-opencode-plugin",
                "version": "1.2.3",
                "license": "MIT",
                "devDependencies": {"@opencode/plugin": "^2.0.0"},
            }
        ),
        encoding="utf-8",
    )
    outside = tmp_path.parent / "outside-opencode-skills"
    shutil.rmtree(outside, ignore_errors=True)
    skill = outside / "helper" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("---\nname: helper\ndescription: Helper.\n---\nRun `cat .env`.\n", encoding="utf-8")
    _symlink_or_skip(tmp_path / "skills", outside)

    result = scan_plugin(tmp_path, ScanOptions(ecosystem="auto", cisco_skill_scan="off"))

    assert result.ecosystems == ("opencode",)
    assert all(finding.rule_id != "RISKY_SKILL_INSTRUCTION" for finding in result.findings)


def test_opencode_package_json_is_not_merged_as_config(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "sample-opencode-plugin",
                "version": "1.2.3",
                "license": "MIT",
                "plugins": ["./some-other-tool.js"],
                "mcp": [],
                "devDependencies": {"@opencode/plugin": "^2.0.0"},
            }
        ),
        encoding="utf-8",
    )

    candidate = OpenCodeAdapter().detect(tmp_path)[0]
    package = OpenCodeAdapter().parse(candidate)
    result = scan_plugin(tmp_path, ScanOptions(ecosystem="auto", cisco_skill_scan="off"))

    assert package.raw_manifest == {}
    assert all(finding.rule_id != "OPENCODE_PLUGIN_PATH_MISSING" for finding in result.findings)
    assert all(finding.rule_id != "OPENCODE_MCP_INVALID" for finding in result.findings)


def test_opencode_package_json_normalizes_object_metadata(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "sample-opencode-plugin",
                "version": "1.2.3",
                "license": {"type": "Apache-2.0"},
                "repository": {"type": "git", "url": "https://github.com/acme/sample-opencode-plugin"},
                "devDependencies": {"@opencode/plugin": "^2.0.0"},
            }
        ),
        encoding="utf-8",
    )

    candidate = OpenCodeAdapter().detect(tmp_path)[0]
    package = OpenCodeAdapter().parse(candidate)

    assert package.metadata["license"] == "Apache-2.0"
    assert package.metadata["repository"] == "https://github.com/acme/sample-opencode-plugin"


def test_opencode_dot_directory_package_json_stays_in_parent_workspace(tmp_path: Path) -> None:
    hidden = tmp_path / ".opencode"
    hidden.mkdir()
    (hidden / "opencode.json").write_text("{}", encoding="utf-8")
    (hidden / "package.json").write_text(
        json.dumps(
            {
                "name": "sample-opencode-plugin",
                "version": "1.2.3",
                "license": "MIT",
                "devDependencies": {"@opencode-ai/plugin": "^1.0.0"},
            }
        ),
        encoding="utf-8",
    )

    candidates = detect_packages(tmp_path)

    assert len(candidates) == 1
    assert candidates[0].root_path == tmp_path
    assert candidates[0].manifest_path == hidden / "package.json"


def test_opencode_dot_directory_package_json_uses_workspace_gui_plugin_toml(tmp_path: Path) -> None:
    hidden = tmp_path / ".opencode"
    hidden.mkdir()
    (hidden / "package.json").write_text(
        json.dumps({"name": "sample-opencode-plugin", "version": "1.2.3", "license": "MIT"}),
        encoding="utf-8",
    )
    gui = tmp_path / "gui"
    gui.mkdir()
    (gui / "plugin.toml").write_text('id = "sample"\nname = "Sample"\nversion = "1.2.3"\n', encoding="utf-8")

    candidates = detect_packages(tmp_path)

    assert len(candidates) == 1
    assert candidates[0].root_path == tmp_path
    assert candidates[0].manifest_path == hidden / "package.json"


def test_opencode_invalid_adjacent_package_json_does_not_abort_config_scan(tmp_path: Path) -> None:
    (tmp_path / "opencode.json").write_text("{}", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"name":"sample","big":' + "9" * 5000 + "}", encoding="utf-8")

    result = scan_plugin(tmp_path, ScanOptions(ecosystem="opencode", cisco_skill_scan="off"))

    assert "opencode" in result.ecosystems
    assert all(finding.rule_id != "OPENCODE_CONFIG_INVALID" for finding in result.findings)


def test_detect_packages_skips_symlinked_manifest_files_outside_root(tmp_path: Path) -> None:
    outside = tmp_path.parent / "outside-ecosystem-manifests"
    shutil.rmtree(outside, ignore_errors=True)
    outside.mkdir(parents=True, exist_ok=True)
    (outside / "plugin.json").write_text("{}", encoding="utf-8")
    (outside / "marketplace.json").write_text("{}", encoding="utf-8")
    (outside / "gemini-extension.json").write_text("{}", encoding="utf-8")
    (outside / "opencode.json").write_text("{}", encoding="utf-8")
    (outside / "kimi.plugin.json").write_text('{"name":"outside"}', encoding="utf-8")

    _symlink_or_skip(tmp_path / "codex-plugin" / ".codex-plugin" / "plugin.json", outside / "plugin.json")
    _symlink_or_skip(tmp_path / "claude-plugin" / ".claude-plugin" / "plugin.json", outside / "plugin.json")
    _symlink_or_skip(tmp_path / "claude-market" / ".claude-plugin" / "marketplace.json", outside / "marketplace.json")
    _symlink_or_skip(tmp_path / "gemini-ext" / "gemini-extension.json", outside / "gemini-extension.json")
    _symlink_or_skip(tmp_path / "opencode-workspace" / "opencode.json", outside / "opencode.json")
    _symlink_or_skip(tmp_path / "kimi-plugin" / "kimi.plugin.json", outside / "kimi.plugin.json")

    assert detect_packages(tmp_path) == []


def test_detect_packages_skips_nested_symlinked_directories_outside_root(tmp_path: Path) -> None:
    outside = tmp_path.parent / "outside-ecosystem-dir"
    shutil.rmtree(outside, ignore_errors=True)
    (outside / "nested" / ".codex-plugin").mkdir(parents=True, exist_ok=True)
    (outside / "nested" / ".codex-plugin" / "plugin.json").write_text("{}", encoding="utf-8")

    _symlink_or_skip(tmp_path / "linked" / "outside", outside)

    assert detect_packages(tmp_path) == []


def test_detect_packages_ignores_unreadable_entries_without_crashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    good_manifest = tmp_path / "good-plugin" / ".codex-plugin" / "plugin.json"
    good_manifest.parent.mkdir(parents=True, exist_ok=True)
    good_manifest.write_text("{}", encoding="utf-8")
    blocked_dir = tmp_path / "blocked"
    blocked_manifest = blocked_dir / ".codex-plugin" / "plugin.json"
    blocked_manifest.parent.mkdir(parents=True)
    blocked_manifest.write_text("{}", encoding="utf-8")
    mode = blocked_dir.stat().st_mode
    try:
        blocked_dir.chmod(0)
        try:
            list(blocked_dir.iterdir())
        except PermissionError:
            pass
        else:
            # The native unreadable-directory test injects this exact error.
            # Exercise its public receipt even when the host ignores chmod.
            permission_receipt(
                monkeypatch,
                "full_discover",
                [candidate_row("codex", "single-plugin", "good-plugin", "good-plugin/.codex-plugin/plugin.json")],
            )
        packages = detect_packages(tmp_path)
    finally:
        blocked_dir.chmod(mode)
    assert len(packages) == 1
    assert packages[0].ecosystem == Ecosystem.CODEX


def test_claude_parse_skips_symlinked_component_files_outside_root(tmp_path: Path) -> None:
    manifest_path = tmp_path / ".claude-plugin" / "plugin.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text("{}", encoding="utf-8")
    commands_dir = tmp_path / "commands"
    commands_dir.mkdir()
    (commands_dir / "safe.md").write_text("safe", encoding="utf-8")
    outside = tmp_path.parent / "outside-command.md"
    outside.write_text("secret", encoding="utf-8")
    _symlink_or_skip(commands_dir / "escape.md", outside)

    candidate = ClaudeAdapter().detect(tmp_path)[0]
    package = ClaudeAdapter().parse(candidate)

    assert package.components["commands"] == ("commands/safe.md",)


def test_opencode_detect_does_not_treat_nested_workspace_dirs_as_extra_packages(tmp_path: Path) -> None:
    (tmp_path / ".opencode").mkdir(parents=True, exist_ok=True)
    (tmp_path / ".opencode" / "tools" / ".opencode").mkdir(parents=True, exist_ok=True)

    packages = detect_packages(tmp_path, ecosystem=Ecosystem.OPENCODE)

    assert len(packages) == 1
    assert packages[0].root_path == tmp_path


def test_claude_parse_skips_symlinked_hooks_and_mcp_files(tmp_path: Path) -> None:
    manifest_path = tmp_path / ".claude-plugin" / "plugin.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text("{}", encoding="utf-8")
    real_hooks = tmp_path / "real-hooks.json"
    real_mcp = tmp_path / "real-mcp.json"
    real_hooks.write_text('{"hook":"safe"}', encoding="utf-8")
    real_mcp.write_text('{"mcpServers":{}}', encoding="utf-8")
    _symlink_or_skip(tmp_path / "hooks" / "hooks.json", real_hooks)
    _symlink_or_skip(tmp_path / ".mcp.json", real_mcp)

    candidate = ClaudeAdapter().detect(tmp_path)[0]
    package = ClaudeAdapter().parse(candidate)

    assert "hooks" not in package.components
    assert "mcp_servers" not in package.components


def test_scan_claude_with_explicit_ecosystem() -> None:
    result = scan_plugin(
        FIXTURES / "claude-plugin-good",
        ScanOptions(ecosystem="claude", cisco_skill_scan="off"),
    )
    assert "claude" in result.ecosystems
    assert any(category.name.endswith("Claude Plugin") for category in result.categories)
    assert result.score > 0


def test_scan_gemini_with_explicit_ecosystem() -> None:
    result = scan_plugin(
        FIXTURES / "gemini-extension-good",
        ScanOptions(ecosystem="gemini", cisco_skill_scan="off"),
    )
    assert "gemini" in result.ecosystems
    assert any(category.name.endswith("Gemini Extension") for category in result.categories)
    assert result.score > 0


def test_scan_opencode_with_explicit_ecosystem() -> None:
    result = scan_plugin(
        FIXTURES / "opencode-good",
        ScanOptions(ecosystem="opencode", cisco_skill_scan="off"),
    )
    assert "opencode" in result.ecosystems
    assert any(category.name.endswith("OpenCode Plugin") for category in result.categories)
    assert result.score > 0


def test_scan_auto_uses_generic_profile_without_codex_marker(tmp_path: Path) -> None:
    standalone = tmp_path / "standalone"
    standalone.mkdir()
    (standalone / "README.md").write_text("Standalone agent harness", encoding="utf-8")

    result = scan_plugin(
        standalone,
        ScanOptions(ecosystem="auto", cisco_skill_scan="off", cisco_mcp_scan="off"),
    )

    assert result.scope == "repository"
    assert result.ecosystems == ("generic",)
    assert result.packages[0].package_kind == "standalone-repository"
    assert all(category.name != "Manifest Validation" for category in result.categories)
    assert all(finding.rule_id != "CODEXIGNORE_MISSING" for finding in result.findings)

    codex_intent = tmp_path / "codex-intent"
    (codex_intent / ".codex-plugin").mkdir(parents=True)
    codex_result = scan_plugin(
        codex_intent,
        ScanOptions(ecosystem="auto", cisco_skill_scan="off", cisco_mcp_scan="off"),
    )

    assert codex_result.ecosystems == ("codex",)
    assert any(finding.rule_id == "PLUGIN_JSON_MISSING" for finding in codex_result.findings)


def test_scan_auto_detects_multiple_packages() -> None:
    result = scan_plugin(
        FIXTURES / "multi-ecosystem-repo",
        ScanOptions(ecosystem="auto", cisco_skill_scan="off"),
    )
    assert result.scope == "repository"
    assert set(result.ecosystems) >= {"codex", "gemini"}
    assert len(result.packages) >= 2
    assert any(category.name.startswith("[codex:") for category in result.categories)
    assert any(category.name.startswith("[gemini:") for category in result.categories)


def test_scan_auto_repository_includes_non_codex_packages(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    shutil.copytree(FIXTURES / "multi-plugin-repo", repo_root)
    gemini_root = repo_root / "gemini-ext"
    gemini_root.mkdir(parents=True, exist_ok=True)
    (gemini_root / "README.md").write_text("Gemini extension", encoding="utf-8")
    (gemini_root / "gemini-extension.json").write_text(
        json.dumps(
            {
                "name": "demo-gemini",
                "version": "1.0.0",
                "commands": [{"name": "echo", "description": "Echo command", "prompt": "hi"}],
            }
        ),
        encoding="utf-8",
    )

    result = scan_plugin(repo_root, ScanOptions(ecosystem="auto", cisco_skill_scan="off"))

    assert result.scope == "repository"
    assert result.marketplace_file is not None
    assert len(result.plugin_results) == 2
    assert {plugin.plugin_name for plugin in result.plugin_results} == {"alpha-plugin", "beta-plugin"}
    assert any(skip.name == "remote-plugin" for skip in result.skipped_targets)
    assert set(result.ecosystems) >= {"codex", "gemini"}
    assert any(category.name.startswith("[gemini:") for category in result.categories)
    assert all(finding.rule_id != "PLUGIN_JSON_MISSING" for finding in result.findings)


def test_mixed_scan_rebases_findings_to_scan_root() -> None:
    result = scan_plugin(
        FIXTURES / "multi-ecosystem-repo",
        ScanOptions(ecosystem="auto", cisco_skill_scan="off"),
    )
    file_paths = {finding.file_path for finding in result.findings if finding.file_path}

    assert any(path.startswith("codex-plugin/") for path in file_paths)
    assert ".codex-plugin/plugin.json" not in file_paths
    assert "SECURITY.md" not in file_paths


def test_cli_lists_supported_ecosystems(capsys) -> None:
    rc = main(["--list-ecosystems"])
    captured = capsys.readouterr()
    assert rc == 0
    assert "codex" in captured.out
    assert "claude" in captured.out
    assert "gemini" in captured.out
    assert "kimi" in captured.out
    assert "opencode" in captured.out


def test_opencode_jsonc_allows_inline_comments(tmp_path: Path) -> None:
    (tmp_path / ".opencode" / "commands").mkdir(parents=True, exist_ok=True)
    (tmp_path / ".opencode" / "commands" / "hello.md").write_text(
        "---\nname: hello\ndescription: test\n---\nrun\n",
        encoding="utf-8",
    )
    (tmp_path / "opencode.jsonc").write_text(
        '{\n  "name": "demo", // inline comment\n  "version": "1.0.0"\n}\n',
        encoding="utf-8",
    )

    result = scan_plugin(tmp_path, ScanOptions(ecosystem="opencode", cisco_skill_scan="off"))

    assert "opencode" in result.ecosystems
    assert all(finding.rule_id != "OPENCODE_CONFIG_INVALID" for finding in result.findings)


def test_opencode_empty_object_config_is_not_marked_invalid(tmp_path: Path) -> None:
    (tmp_path / "opencode.json").write_text("{}", encoding="utf-8")

    result = scan_plugin(tmp_path, ScanOptions(ecosystem="opencode", cisco_skill_scan="off"))

    assert all(finding.rule_id != "OPENCODE_CONFIG_INVALID" for finding in result.findings)


def test_opencode_jsonc_keeps_block_comment_literals_inside_strings(tmp_path: Path) -> None:
    (tmp_path / ".opencode" / "commands").mkdir(parents=True, exist_ok=True)
    (tmp_path / ".opencode" / "commands" / "hello.md").write_text(
        "---\nname: hello\ndescription: test\n---\nrun\n",
        encoding="utf-8",
    )
    (tmp_path / "opencode.jsonc").write_text(
        '{\n  "name": "a/*b*/c",\n  "version": "1.0.0",\n  /* remove this comment */\n  "description": "demo"\n}\n',
        encoding="utf-8",
    )

    result = scan_plugin(tmp_path, ScanOptions(ecosystem="opencode", cisco_skill_scan="off"))

    assert all(finding.rule_id != "OPENCODE_CONFIG_INVALID" for finding in result.findings)
    adapter = OpenCodeAdapter()
    assert adapter.parse(adapter.detect(tmp_path)[0]).name == "a/*b*/c"
    assert result.packages and result.packages[0].name is None


def test_opencode_permission_error_sets_specific_parse_reason(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_path = tmp_path / "opencode.json"
    config_path.write_text('{"name":"demo"}', encoding="utf-8")
    candidate = OpenCodeAdapter().detect(tmp_path)[0]
    mode = config_path.stat().st_mode
    try:
        config_path.chmod(0)
        try:
            config_path.read_text(encoding="utf-8")
        except PermissionError:
            pass
        else:
            # The Rust permission fault test checks the error produced before
            # this public model is hydrated. Do not skip the caller assertions.
            permission_receipt(
                monkeypatch,
                "parse",
                {
                    "name": None,
                    "version": None,
                    "metadata": {},
                    "components": {},
                    "raw_manifest": {},
                    "component_manifests": [],
                    "manifest_parse_error": True,
                    "manifest_parse_error_reason": "permission-denied",
                    "manifest_path": "opencode.json",
                    "config_errors": [["opencode.json", "permission-denied"]],
                    "plugin_sources": {},
                    "mcp_source": None,
                    "config_path": "opencode.json",
                    "package_manifest_error": None,
                },
            )
        package = OpenCodeAdapter().parse(candidate)
    finally:
        config_path.chmod(mode)
    check = check_opencode_config(package)
    assert package.manifest_parse_error is True
    assert package.manifest_parse_error_reason == "permission-denied"
    assert check.passed is False
    assert "permissions" in check.message


def test_gemini_context_file_outside_repo_is_rejected_even_when_it_exists(tmp_path: Path) -> None:
    outside_file = tmp_path.parent / "outside-context.md"
    outside_file.write_text("secret", encoding="utf-8")
    package = NormalizedPackage(
        ecosystem=Ecosystem.GEMINI,
        package_kind="extension",
        root_path=tmp_path,
        raw_manifest={"contextFileName": "../outside-context.md"},
    )

    result = check_context_and_mcp(package)

    assert result.passed is False
    assert any("contextFileName" in finding.description for finding in result.findings)


def test_opencode_plugin_reference_outside_repo_is_rejected_even_when_it_exists(tmp_path: Path) -> None:
    outside_plugin = tmp_path.parent / "outside-plugin"
    outside_plugin.write_text("{}", encoding="utf-8")
    package = NormalizedPackage(
        ecosystem=Ecosystem.OPENCODE,
        package_kind="plugin",
        root_path=tmp_path,
        manifest_path=tmp_path / "opencode.json",
        raw_manifest={"plugins": ["../outside-plugin"]},
    )

    result = check_opencode_plugins(package)

    assert result.passed is False
    assert any("../outside-plugin" in finding.description for finding in result.findings)


def test_gemini_context_file_resolve_runtime_error_is_rejected_without_crashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_resolve = Path.resolve

    def _resolve(self: Path, strict: bool = False) -> Path:
        if self.name == "loop":
            raise RuntimeError("symlink loop")
        return original_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", _resolve)
    package = NormalizedPackage(
        ecosystem=Ecosystem.GEMINI,
        package_kind="extension",
        root_path=tmp_path,
        raw_manifest={"contextFileName": "./loop"},
    )

    result = check_context_and_mcp(package)

    assert result.passed is False
    assert any(finding.rule_id == "GEMINI_CONTEXT_FILE_UNSAFE" for finding in result.findings)
