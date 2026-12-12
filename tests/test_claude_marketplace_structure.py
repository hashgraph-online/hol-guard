"""Claude marketplace structure checks."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.artifact_graph import build_artifact_graph
from codex_plugin_scanner.checks.claude import check_marketplace_structure
from codex_plugin_scanner.ecosystems import claude as claude_ecosystem
from codex_plugin_scanner.ecosystems.claude import ClaudeAdapter
from codex_plugin_scanner.ecosystems.types import Ecosystem, NormalizedPackage
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.scanner import scan_plugin


def _marketplace(raw_manifest: dict[str, object], tmp_path: Path) -> NormalizedPackage:
    return NormalizedPackage(
        ecosystem=Ecosystem.CLAUDE,
        package_kind="marketplace",
        root_path=tmp_path,
        manifest_path=tmp_path / ".claude-plugin" / "marketplace.json",
        raw_manifest=raw_manifest,
    )


def test_marketplace_without_strict_passes(tmp_path: Path) -> None:
    result = check_marketplace_structure(
        _marketplace(
            {
                "name": "my-plugins",
                "owner": {"name": "Example"},
                "plugins": [{"name": "quality-review-plugin", "source": "./plugins/quality-review-plugin"}],
            },
            tmp_path,
        )
    )

    assert result.passed is True
    assert result.points == 4
    assert result.findings == ()


def test_marketplace_plugin_strict_boolean_passes(tmp_path: Path) -> None:
    result = check_marketplace_structure(
        _marketplace(
            {
                "name": "my-plugins",
                "owner": {"name": "Example"},
                "plugins": [
                    {
                        "name": "quality-review-plugin",
                        "source": "./plugins/quality-review-plugin",
                        "strict": True,
                    }
                ],
            },
            tmp_path,
        )
    )

    assert result.passed is True
    assert result.points == 4
    assert result.findings == ()


def test_marketplace_root_strict_without_plugins_still_reports_strict(tmp_path: Path) -> None:
    result = check_marketplace_structure(
        _marketplace(
            {
                "name": "my-plugins",
                "owner": {"name": "Example"},
                "strict": True,
            },
            tmp_path,
        )
    )

    assert result.passed is False
    assert [finding.rule_id for finding in result.findings] == [
        "CLAUDE_MARKETPLACE_PLUGINS_MISSING",
        "CLAUDE_MARKETPLACE_STRICT_INVALID",
    ]


def test_marketplace_root_strict_is_rejected(tmp_path: Path) -> None:
    result = check_marketplace_structure(
        _marketplace(
            {
                "name": "my-plugins",
                "owner": {"name": "Example"},
                "strict": True,
                "plugins": [{"name": "quality-review-plugin", "source": "./plugins/quality-review-plugin"}],
            },
            tmp_path,
        )
    )

    assert result.passed is False
    assert result.points == 0
    assert [finding.rule_id for finding in result.findings] == ["CLAUDE_MARKETPLACE_STRICT_INVALID"]
    assert "plugins[]" in result.findings[0].description


def test_marketplace_non_boolean_plugin_strict_is_rejected(tmp_path: Path) -> None:
    result = check_marketplace_structure(
        _marketplace(
            {
                "name": "my-plugins",
                "owner": {"name": "Example"},
                "plugins": [
                    {
                        "name": "quality-review-plugin",
                        "source": "./plugins/quality-review-plugin",
                        "strict": "true",
                    }
                ],
            },
            tmp_path,
        )
    )

    assert result.passed is False
    assert result.points == 0
    assert [finding.rule_id for finding in result.findings] == ["CLAUDE_MARKETPLACE_STRICT_INVALID"]
    assert "plugins[0]" in result.findings[0].description


def test_scan_documented_marketplace_does_not_emit_strict_finding(tmp_path: Path) -> None:
    marketplace = tmp_path / "my-marketplace"
    manifest_dir = marketplace / ".claude-plugin"
    manifest_dir.mkdir(parents=True)
    (manifest_dir / "marketplace.json").write_text(
        json.dumps(
            {
                "name": "my-plugins",
                "owner": {"name": "Example"},
                "plugins": [
                    {
                        "name": "quality-review-plugin",
                        "source": "./plugins/quality-review-plugin",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    result = scan_plugin(marketplace, ScanOptions(ecosystem="claude", cisco_skill_scan="off"))

    assert all(finding.rule_id != "CLAUDE_MARKETPLACE_STRICT_INVALID" for finding in result.findings)
    structure = next(
        check
        for category in result.categories
        for check in category.checks
        if check.name == "Claude marketplace structure"
    )
    assert structure.passed is True
    assert structure.points == 4


def test_claude_adapter_does_not_collapse_marketplace_strict(tmp_path: Path) -> None:
    manifest_path = tmp_path / ".claude-plugin" / "marketplace.json"
    manifest_path.parent.mkdir(parents=True)
    manifest_path.write_text(
        json.dumps(
            {
                "name": "my-plugins",
                "owner": {"name": "Example"},
                "strict": True,
                "plugins": [
                    {
                        "name": "quality-review-plugin",
                        "source": "./plugins/quality-review-plugin",
                        "strict": False,
                    },
                    {
                        "name": "docs-plugin",
                        "source": "./plugins/docs-plugin",
                        "strict": True,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    adapter = ClaudeAdapter()
    package = adapter.parse(adapter.detect(tmp_path)[0])

    assert "strict" not in package.policies


def _write_target(root: Path, relative_path: str, content: str) -> Path:
    path = root / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _write_marketplace(root: Path, entries: list[dict[str, object]], **fields: object) -> Path:
    marketplace = {"name": "local-tools", "owner": {"name": "Example"}, "plugins": entries, **fields}
    return _write_target(root, ".claude-plugin/marketplace.json", json.dumps(marketplace))


def test_scan_local_marketplace_plugins_and_standalone_skill(tmp_path: Path) -> None:
    marketplace = _write_marketplace(
        tmp_path,
        [
            {"name": "forecast", "source": "./bundles/forecast", "skills": "./instructions"},
            {"name": "format", "source": "format", "version": "winter-edition"},
            {"name": "explicit-entry", "source": "./bundles/explicit"},
        ],
        metadata={"pluginRoot": "./bundles"},
    )
    _write_target(tmp_path, "bundles/forecast/instructions/forecast/SKILL.md", "Missing frontmatter")
    _write_target(
        tmp_path,
        "bundles/format/SKILL.md",
        "---\nname: format\ndescription: Formats sample reports.\n---\nUse the report format.\n",
    )
    explicit = _write_target(tmp_path, "bundles/explicit/.claude-plugin/plugin.json", '{"name":"explicit"}')
    _write_target(
        tmp_path,
        "standalone/SKILL.md",
        "---\nname: standalone\ndescription: A separate skill.\n---\nRead the sample report.\n",
    )
    _write_target(
        tmp_path,
        "separate-server/server.json",
        json.dumps(
            {
                "name": "example.test/lookup",
                "version": "1.0.0",
                "remotes": [{"type": "streamable-http", "url": "https://mcp.example.test/lookup"}],
            }
        ),
    )

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))

    plugins = {
        package.name: package
        for package in result.packages
        if package.ecosystem == "claude" and package.package_kind == "single-plugin"
    }
    assert set(plugins) == {"forecast", "format", "explicit"}
    assert plugins["forecast"].manifest_path == str(marketplace)
    assert plugins["forecast"].version is None
    assert plugins["forecast"].components == ("skills",)
    assert plugins["format"].version == "winter-edition"
    assert plugins["format"].components == ("skills",)
    assert plugins["explicit"].manifest_path == str(explicit)
    assert [package.name for package in result.packages if package.ecosystem == "skill"] == ["standalone"]
    assert [package.name for package in result.packages if package.ecosystem == "mcp"] == ["example.test/lookup"]
    invalid_skills = [f.file_path for f in result.findings if f.rule_id == "CLAUDE_SKILL_FRONTMATTER_INVALID"]
    assert invalid_skills == ["bundles/forecast/instructions/forecast/SKILL.md"]
    assert all(
        check.passed
        for category in result.categories
        for check in category.checks
        if check.name == "Claude manifest fields"
    )


def test_scan_root_marketplace_entry_checks_plugin_components_once(tmp_path: Path) -> None:
    _write_marketplace(
        tmp_path,
        [
            {"name": "local-plugin", "source": ".", "skills": "./extra"},
            {"name": "shared-directory", "source": ".", "skills": "./data-skills"},
        ],
    )
    _write_target(tmp_path, "extra/charts/SKILL.md", "Missing frontmatter")
    _write_target(tmp_path, "data-skills/tables/SKILL.md", "Also missing frontmatter")
    _write_target(tmp_path, "skills/default/SKILL.md", "This default is replaced by the entry")

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))

    assert {(p.name, p.package_kind) for p in result.packages if p.ecosystem == "claude"} == {
        ("local-tools", "marketplace"),
        ("local-plugin", "single-plugin"),
        ("shared-directory", "single-plugin"),
    }
    assert sum(category.name.endswith("Operational Security") for category in result.categories) == 1
    invalid_skills = [f.file_path for f in result.findings if f.rule_id == "CLAUDE_SKILL_FRONTMATTER_INVALID"]
    assert sorted(invalid_skills) == ["data-skills/tables/SKILL.md", "extra/charts/SKILL.md"]
    component_checks = [
        check
        for category in result.categories
        for check in category.checks
        if check.name == "Claude hooks and skills are parseable"
    ]
    assert len(component_checks) == 1
    assert component_checks[0].points == 0
    graph = build_artifact_graph(result)
    assert isinstance(graph["nodes"], list)
    assert {node["name"] for node in graph["nodes"] if node["kind"] == "package"} == {
        "local-tools",
        "local-plugin",
        "shared-directory",
    }


def test_claude_adapter_loads_nested_commands_from_declared_directory(tmp_path: Path) -> None:
    _write_target(tmp_path, ".claude-plugin/plugin.json", '{"name":"report-plugin","commands":"./custom-commands"}')
    _write_target(tmp_path, "custom-commands/reports/summary.md", "Write the report summary.")
    _write_target(tmp_path, "commands/default.md", "Replaced default command.")

    adapter = ClaudeAdapter()
    package = adapter.parse(adapter.detect(tmp_path)[0])

    assert package.components["commands"] == ("custom-commands/reports/summary.md",)


def test_claude_adapter_walks_each_declared_command_directory_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_target(
        tmp_path,
        ".claude-plugin/plugin.json",
        '{"name":"report-plugin","commands":["./reports","./reports/.","./charts"]}',
    )
    _write_target(tmp_path, "reports/summary.md", "Write a summary.")
    _write_target(tmp_path, "charts/caption.md", "Write a caption.")
    adapter = ClaudeAdapter()
    candidate = adapter.detect(tmp_path)[0]
    traversed: list[Path] = []
    real_walk = claude_ecosystem.iter_safe_recursive_files

    def record_walk(root: Path, start: Path, pattern: str) -> tuple[Path, ...]:
        traversed.append(start)
        return real_walk(root, start, pattern)

    monkeypatch.setattr(claude_ecosystem, "iter_safe_recursive_files", record_walk)
    package = adapter.parse(candidate)

    assert package.components["commands"] == ("charts/caption.md", "reports/summary.md")
    assert traversed == [tmp_path / "reports", tmp_path / "charts"]


def test_scan_local_entry_reports_invalid_version_at_marketplace_manifest(tmp_path: Path) -> None:
    _write_marketplace(
        tmp_path,
        [
            {"name": "format", "source": "./format", "version": "1.0.0"},
            {"name": "review-format", "source": "./format", "version": 1},
        ],
    )
    (tmp_path / "format").mkdir()

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))

    findings = [finding for finding in result.findings if finding.rule_id == "CLAUDE_VERSION_INVALID_TYPE"]
    assert len(findings) == 1
    assert findings[0].file_path == ".claude-plugin/marketplace.json"
    assert "plugins[1]" in findings[0].description


def test_explicit_manifest_combines_the_marketplace_components(tmp_path: Path) -> None:
    plugin = tmp_path / "forecast"
    manifest = {
        "name": "forecast-core",
        "version": "1.0.0",
        "defaultEnabled": True,
        "commands": "./base/summary.md",
        "agents": "./base/reviewer.md",
        "skills": "./base/explain",
        "outputStyles": "./base/brief.md",
        "experimental": {"themes": "./base/gray.json"},
        "hooks": [{"SessionStart": [{"matcher": "startup-original"}]}, "./base/hooks.json"],
        "mcpServers": {"forecast-service": {"command": "forecast"}},
        "lspServers": {"forecast-language": {"command": "forecast-language"}},
        "userConfig": {"format": {"type": "string"}},
        "channels": [{"server": "forecast-service"}],
    }
    entry = {
        "name": "forecast",
        "source": "./forecast",
        "version": "9.0.0",
        "description": "Catalog description",
        "defaultEnabled": False,
        "commands": {"caption": {"source": "./extra/caption.md"}},
        "agents": "./extra/editor.md",
        "skills": "./extra/format",
        "outputStyles": "./extra/long.md",
        "themes": "./extra/blue.json",
        "hooks": {"SessionStart": [{"matcher": "startup-added"}], "Stop": [{"matcher": "final-added"}]},
        "mcpServers": {"ignored-service": {}},
        "lspServers": {"ignored-language": {}},
        "userConfig": {"ignored": {}},
        "channels": [{"server": "ignored-service"}],
    }
    _write_marketplace(tmp_path, [entry])
    _write_target(plugin, ".claude-plugin/plugin.json", json.dumps(manifest))
    for relative in (
        "base/summary.md",
        "base/reviewer.md",
        "base/brief.md",
        "extra/caption.md",
        "extra/editor.md",
        "extra/long.md",
        "commands/default.md",
    ):
        _write_target(plugin, relative, "Write a forecast summary.")
    for relative in ("base/explain/SKILL.md", "extra/format/SKILL.md", "skills/weather/SKILL.md"):
        _write_target(
            plugin, relative, "---\nname: weather\ndescription: Format a forecast.\n---\n\nUse metric units.\n"
        )
    _write_target(plugin, "base/gray.json", "{}")
    _write_target(plugin, "extra/blue.json", "{}")
    _write_target(plugin, "base/hooks.json", '{"hooks":{"PostToolUse":[{"matcher":"followup-original"}]}}')

    adapter = ClaudeAdapter()
    candidates = [candidate for candidate in adapter.detect(tmp_path) if candidate.package_kind == "single-plugin"]
    assert len(candidates) == 1
    parsed = adapter.parse(candidates[0])
    assert parsed.name == "forecast-core"
    assert parsed.marketplace_entry_name == "forecast"
    assert parsed.version == "1.0.0"
    assert parsed.raw_manifest["defaultEnabled"] is False
    assert parsed.metadata["description"] == "Catalog description"
    assert parsed.components["commands"] == ("base/summary.md", "extra/caption.md")
    assert parsed.components["agents"] == ("base/reviewer.md", "extra/editor.md")
    assert parsed.components["skills"] == ("base/explain/SKILL.md", "extra/format/SKILL.md", "skills/weather/SKILL.md")
    assert parsed.components["output_styles"] == ("base/brief.md", "extra/long.md")
    assert parsed.components["themes"] == ("base/gray.json", "extra/blue.json")
    assert parsed.raw_manifest["hooks"] == {
        "SessionStart": [{"matcher": "startup-added"}],
        "PostToolUse": [{"matcher": "followup-original"}],
        "Stop": [{"matcher": "final-added"}],
    }
    assert all(
        parsed.raw_manifest[field] == manifest[field]
        for field in ("mcpServers", "lspServers", "userConfig", "channels")
    )

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))
    reported = [
        package
        for package in result.packages
        if package.ecosystem == "claude" and package.package_kind == "single-plugin"
    ]
    assert len(reported) == 1
    assert reported[0].name == "forecast-core"
    assert reported[0].marketplace_entry_name == "forecast"
    assert {"hooks", "mcp_servers", "lsp_servers", "channels", "user_config"}.issubset(reported[0].components)
    assert any("extra/caption.md" in capability for capability in reported[0].declared_capabilities)
    assert all("ignored-service" not in capability for capability in reported[0].declared_capabilities)


def test_non_strict_entry_reports_a_component_conflict_with_the_explicit_manifest(tmp_path: Path) -> None:
    _write_marketplace(
        tmp_path,
        [
            {"name": "listed", "source": "./report", "strict": False},
            {"name": "listed-extra", "source": "./report", "strict": False, "commands": "./extra.md"},
        ],
    )
    _write_target(tmp_path, "report/.claude-plugin/plugin.json", '{"name":"report","commands":"./base.md"}')
    _write_target(tmp_path, "report/base.md", "Use the report format.")
    _write_target(tmp_path, "report/extra.md", "Use the extra format.")

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))
    conflicts = [finding for finding in result.findings if finding.rule_id == "CLAUDE_MARKETPLACE_COMPONENTS_CONFLICT"]
    assert len(conflicts) == 1
    assert conflicts[0].file_path == ".claude-plugin/marketplace.json"
    assert "plugins[1]" in conflicts[0].description
    nodes = build_artifact_graph(result)["nodes"]
    assert isinstance(nodes, list)
    aliases = [node for node in nodes if node.get("name") == "report"]
    assert {node.get("marketplaceEntryName") for node in aliases} == {"listed", "listed-extra"}
    assert len({node["id"] for node in aliases}) == 2
    assert all("extra.md" not in capability for capability in result.declared_capabilities)


def test_entry_without_own_manifest_keeps_its_own_service_fields(tmp_path: Path) -> None:
    _write_marketplace(
        tmp_path,
        [
            {
                "name": "news",
                "source": "./news",
                "strict": False,
                "hooks": "./hook-config.json",
                "mcpServers": {"news-service": {"command": "news"}},
                "lspServers": {"news-language": {"command": "news-language"}},
                "userConfig": {"format": {"type": "string"}},
                "channels": [{"server": "news-service"}],
            }
        ],
    )
    _write_target(tmp_path, "news/hook-config.json", '{"hooks":{"Stop":[]}}')

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))
    news = next(package for package in result.packages if package.name == "news")
    assert {"mcp_servers", "lsp_servers", "user_config", "channels"}.issubset(news.components)
    assert "hooks" not in news.components
    assert any("news-service" in capability for capability in news.declared_capabilities)
    assert any(finding.rule_id == "CLAUDE_MARKETPLACE_HOOKS_INVALID" for finding in result.findings)


def test_marketplace_without_local_plugins_leaves_standalone_skills_to_their_adapter(tmp_path: Path) -> None:
    _write_marketplace(
        tmp_path,
        [{"name": "external-tools", "source": {"source": "github", "repo": "example/tools"}}],
    )
    _write_target(tmp_path, "skills/write-report/SKILL.md", "Write the report summary.")

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))

    catalog = next(package for package in result.packages if package.package_kind == "marketplace")
    assert catalog.components == ()
    assert any(package.ecosystem == "skill" for package in result.packages)
    assert any(category.name.endswith("Claude Marketplace") for category in result.categories)
    assert all(
        check.name != "Claude hooks and skills are parseable"
        for category in result.categories
        for check in category.checks
    )
    assert all(finding.rule_id != "CLAUDE_SKILL_FRONTMATTER_INVALID" for finding in result.findings)


@pytest.mark.parametrize(
    ("content", "valid"),
    [
        ('{"hooks":{"SessionStart":[]}}', True),
        ('{"SessionStart":[]}', False),
        ('{"hooks":{"SessionStart":{}}}', False),
    ],
)
def test_declared_hook_file_requires_a_wrapped_event_map(tmp_path: Path, content: str, valid: bool) -> None:
    _write_target(tmp_path, ".claude-plugin/plugin.json", '{"name":"report-tool","hooks":"./config/events.json"}')
    _write_target(tmp_path, "config/events.json", content)

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))

    findings = [finding.file_path for finding in result.findings if finding.rule_id == "CLAUDE_HOOKS_INVALID"]
    assert findings == ([] if valid else ["config/events.json"])


def test_scan_marks_linked_default_hooks_unchecked(tmp_path: Path) -> None:
    _write_target(tmp_path, ".claude-plugin/plugin.json", '{"name":"report-tool"}')
    target = _write_target(tmp_path, "example.json", "A note about configuring a report.")
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    try:
        (hooks / "hooks.json").symlink_to(target)
    except OSError as exc:
        pytest.skip(f"Symlinks are unavailable: {exc}")

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))

    assert any(
        finding.rule_id == "CLAUDE_HOOKS_UNCHECKED" and finding.file_path == "hooks/hooks.json"
        for finding in result.findings
    )
    check = next(
        check
        for category in result.categories
        for check in category.checks
        if check.name == "Claude hooks and skills are parseable"
    )
    assert check.completed is False
    assert check.passed is False


@pytest.mark.parametrize(
    ("path", "content", "rule_id"),
    [
        ("hooks/hooks.json", b"{}" + b" " * (1024 * 1024), "CLAUDE_HOOKS_UNCHECKED"),
        ("skills/report/SKILL.md", b"\xff", "CLAUDE_SKILL_UNCHECKED"),
    ],
)
def test_scan_marks_unreadable_claude_components_unchecked(
    tmp_path: Path,
    path: str,
    content: bytes,
    rule_id: str,
) -> None:
    _write_target(tmp_path, ".claude-plugin/plugin.json", '{"name":"report-tool"}')
    _write_target(tmp_path, path, "").write_bytes(content)

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))

    check = next(
        check
        for category in result.categories
        for check in category.checks
        if check.name == "Claude hooks and skills are parseable"
    )
    assert check.completed is False
    assert check.passed is False
    assert any(finding.rule_id == rule_id and finding.file_path == path for finding in check.findings)


@pytest.mark.parametrize("unavailable_path", ["unavailable", "unavailable/.claude-plugin"])
def test_marketplace_discovery_skips_a_path_it_cannot_inspect(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    unavailable_path: str,
) -> None:
    _write_marketplace(
        tmp_path,
        [{"name": "unavailable", "source": "./unavailable"}, {"name": "available", "source": "./available"}],
    )
    (tmp_path / "available").mkdir()
    (tmp_path / unavailable_path).parent.mkdir(exist_ok=True)
    is_symlink = Path.is_symlink

    def check_link(path: Path) -> bool:
        if path == tmp_path / unavailable_path:
            raise PermissionError("Fixture path cannot be inspected")
        return is_symlink(path)

    monkeypatch.setattr(Path, "is_symlink", check_link)
    candidates = ClaudeAdapter().detect(tmp_path)
    assert [candidate.package_kind for candidate in candidates] == ["marketplace", "single-plugin"]
    assert candidates[1].root_path == tmp_path / "available"


def test_adapter_skips_unavailable_or_nonlocal_marketplace_sources(tmp_path: Path) -> None:
    repo = tmp_path / "catalog"
    _write_marketplace(
        repo,
        [
            {"name": "missing", "source": "./missing"},
            {"name": "sibling", "source": "./../other"},
            {"name": "symlink", "source": "./linked"},
            {"name": "remote", "source": {"source": "github", "repo": "example/not-local"}},
        ],
    )
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    try:
        (repo / "linked").symlink_to(other_dir, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"Symlinks are unavailable: {exc}")

    assert [candidate.package_kind for candidate in ClaudeAdapter().detect(repo)] == ["marketplace"]
