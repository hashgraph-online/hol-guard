"""Scanner coverage for portable Agent Plugins packages."""

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.ecosystems import agent_plugins
from codex_plugin_scanner.ecosystems.detect import detect_packages
from codex_plugin_scanner.ecosystems.types import Ecosystem
from codex_plugin_scanner.guard.plugin_kit import cli as plugin_kit
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.path_support import DEFAULT_SAFE_READ_LIMIT_BYTES
from codex_plugin_scanner.scanner import scan_plugin
from codex_plugin_scanner.universal_result import build_universal_result

SCHEMA = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json"
OPTIONS = ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off")
OPENAI_SETTINGS_PREFIX = "agent-plugin-openai-settings:"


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


@pytest.mark.parametrize("source", ["./", "./nested"])
def test_marketplace_counts_only_portable_sources_in_the_same_scan(tmp_path: Path, source: str) -> None:
    _write_plugin(tmp_path / source)
    marketplace = tmp_path / ".agents/plugins/marketplace.json"
    marketplace.parent.mkdir(parents=True)
    other = tmp_path / "other"
    other.mkdir()
    (other / "plugin.json").write_text('{"name":"other"}', encoding="utf-8")
    entries = [
        {"name": name, "source": {"source": "local", "path": path}}
        for name, path in (("trail-guide", source), ("other", "./other"))
    ]
    marketplace.write_text(json.dumps({"name": "maps", "plugins": entries}), encoding="utf-8")

    result = scan_plugin(tmp_path, OPTIONS)
    assert [target.name for target in result.skipped_targets] == ["other"]
    assert sum(package.ecosystem == "agent-plugins" for package in result.packages) == 1
    restricted = scan_plugin(tmp_path, ScanOptions(ecosystem="codex"))
    assert [target.name for target in restricted.skipped_targets] == ["trail-guide", "other"]


def test_portable_manifest_and_codex_compatibility_manifest_are_detected(tmp_path):
    _write_plugin(tmp_path)
    compatibility = tmp_path / ".codex-plugin"
    compatibility.mkdir()
    (compatibility / "plugin.json").write_text('{"name":"trail-guide","version":"1.2.0"}', encoding="utf-8")

    assert [package.ecosystem for package in detect_packages(tmp_path)] == [Ecosystem.AGENT_PLUGINS, Ecosystem.CODEX]
    assert [package.ecosystem for package in detect_packages(tmp_path, Ecosystem.CODEX)] == [Ecosystem.CODEX]


@pytest.mark.parametrize(
    ("inline", "expected"),
    [
        (None, "hooks/legacy.json"),
        ("invalid", "hooks/legacy.json"),
        ({}, "hooks/hooks.json"),
        ({"hooks": "./hooks/catalog.json"}, "hooks/catalog.json"),
        ({"hooks": []}, None),
    ],
)
def test_portable_openai_hooks_use_only_the_selected_settings(tmp_path, inline, expected):
    extensions = {} if inline is None else {"com.openai": inline}
    _write_plugin(tmp_path, version="1.0.0", extensions=extensions)
    compatibility = tmp_path / ".codex-plugin"
    compatibility.mkdir()
    (compatibility / "plugin.json").write_text(
        json.dumps({"name": "other-guide", "version": "2.0.0", "hooks": "./hooks/legacy.json"}),
        encoding="utf-8",
    )
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    for filename in ("legacy.json", "hooks.json", "catalog.json"):
        (hooks / filename).write_text(json.dumps({"hooks": {"SessionStart": []}}), encoding="utf-8")

    candidates = detect_packages(tmp_path)
    assert [candidate.ecosystem for candidate in candidates] == [Ecosystem.AGENT_PLUGINS, Ecosystem.CODEX]
    package = agent_plugins.AgentPluginsAdapter().parse(candidates[0])

    assert (package.name, package.version) == ("trail-guide", "1.0.0")
    assert package.components.get("hooks") == ((expected,) if expected else None)
    assert package.component_manifests == (({"hooks": {"SessionStart": []}},) if expected else ())


def test_portable_openai_inline_hooks_include_declared_events(tmp_path):
    _write_plugin(tmp_path, extensions={"com.openai": {"hooks": {"hooks": {"SessionStart": []}}}})

    result = scan_plugin(tmp_path, OPTIONS)

    assert "hooks:SessionStart" in result.declared_capabilities


def test_manifest_cannot_claim_verified_portable_hooks(tmp_path):
    _write_plugin(
        tmp_path,
        capabilities={
            "portable_hook_execution": ["PostToolUse/host"],
            " portable_hook_input ": ["tool_result"],
        },
    )

    result = scan_plugin(tmp_path, OPTIONS)

    assert result.ecosystems == ("agent-plugins",)
    assert not any("portable_hook_" in capability for capability in result.declared_capabilities)


def test_portable_openai_hooks_keep_local_evidence_and_skip_external_files(tmp_path):
    package_root = tmp_path / "guide"
    _write_plugin(
        package_root,
        extensions={"com.openai": {"hooks": ["./local.json", "./../external.json"]}},
    )
    (package_root / "local.json").write_text(json.dumps({"hooks": {"SessionStart": []}}), encoding="utf-8")
    (tmp_path / "external.json").write_text(json.dumps({"hooks": {"PostToolUse": []}}), encoding="utf-8")

    result = scan_plugin(package_root, OPTIONS)

    assert "hooks:SessionStart" in result.declared_capabilities
    assert "hooks:PostToolUse" not in result.declared_capabilities
    gap = next(
        integration for integration in result.integrations if integration.name.startswith(OPENAI_SETTINGS_PREFIX)
    )
    assert gap.status == "partial"


def test_portable_openai_hook_limit_preserves_first_source_and_marks_partial(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_plugins, "_MAX_OPENAI_HOOK_SOURCES", 1)
    hooks = [{"hooks": {"SessionStart": []}}, {"hooks": {"PostToolUse": []}}]
    _write_plugin(tmp_path, extensions={"com.openai": {"hooks": hooks}})

    result = scan_plugin(tmp_path, OPTIONS)

    assert "hooks:SessionStart" in result.declared_capabilities
    assert "hooks:PostToolUse" not in result.declared_capabilities
    assert any(
        integration.name == f"{OPENAI_SETTINGS_PREFIX}1" and integration.status == "partial"
        for integration in result.integrations
    )


def test_portable_openai_app_and_onboarding_paths_use_only_the_inline_object(tmp_path):
    _write_plugin(
        tmp_path,
        extensions={"com.openai": {"apps": "./.app.json", "onboardingSkill": "./skills/setup/SKILL.md"}},
    )
    (tmp_path / ".app.json").write_text(
        json.dumps({"apps": {"trail-maps": {"id": "plugin_asdk_app_example"}}}), encoding="utf-8"
    )
    skill_root = tmp_path / "skills" / "setup"
    skill_root.mkdir(parents=True)
    (skill_root / "SKILL.md").write_text(
        "---\nname: setup\ndescription: Set up trail maps.\n---\nRead the public guide.\n", encoding="utf-8"
    )
    compatibility = tmp_path / ".codex-plugin"
    compatibility.mkdir()
    (compatibility / "plugin.json").write_text(
        json.dumps({"name": "other-guide", "onboardingSkill": "./missing/SKILL.md"}), encoding="utf-8"
    )

    result = scan_plugin(tmp_path, OPTIONS)
    portable = next(package for package in result.packages if package.ecosystem == Ecosystem.AGENT_PLUGINS.value)

    assert "component:openai_app_mapping:.app.json" in portable.declared_capabilities
    assert "component:openai_onboarding_skill:skills/setup/SKILL.md" in portable.declared_capabilities
    assert all("plugin_asdk_app_example" not in capability for capability in portable.declared_capabilities)
    assert all(not integration.name.startswith(OPENAI_SETTINGS_PREFIX) for integration in result.integrations)


@pytest.mark.parametrize("oversized", [False, True])
def test_portable_openai_unreadable_compatibility_manifest_reports_partial(tmp_path, oversized):
    _write_plugin(tmp_path)
    compatibility = tmp_path / ".codex-plugin"
    compatibility.mkdir()
    overlay = json.dumps({"hooks": "./custom.json"}) if oversized else "[]"
    if oversized:
        overlay += " " * DEFAULT_SAFE_READ_LIMIT_BYTES
    (compatibility / "plugin.json").write_text(overlay, encoding="utf-8")

    result = scan_plugin(tmp_path, ScanOptions(ecosystem="agent-plugins", cisco_mcp_scan="off", cisco_skill_scan="off"))

    gap = next(
        integration for integration in result.integrations if integration.name.startswith(OPENAI_SETTINGS_PREFIX)
    )
    assert gap.status == "partial"
    assert "compatibility manifest" in gap.message
    finding = next(f for f in result.findings if f.rule_id == "AGENT_PLUGIN_OPENAI_SETTINGS_UNCHECKED")
    assert finding.file_path == ".codex-plugin/plugin.json"


@pytest.mark.parametrize("inline", [False, True])
def test_settings_gap_points_to_selected_nested_declaration(tmp_path, inline):
    root = tmp_path / "plugins" / "trail-guide"
    settings = {"hooks": "./missing.json"}
    _write_plugin(root, extensions={"com.openai": settings} if inline else {})
    overlay = root / ".codex-plugin" / "plugin.json"
    overlay.parent.mkdir()
    overlay.write_text(json.dumps(settings), encoding="utf-8")

    result = scan_plugin(tmp_path, ScanOptions(ecosystem="agent-plugins", cisco_mcp_scan="off", cisco_skill_scan="off"))

    findings = [f for f in result.findings if f.rule_id == "AGENT_PLUGIN_OPENAI_SETTINGS_UNCHECKED"]
    expected = root / "plugin.json" if inline else overlay
    assert [f.file_path for f in findings] == [expected.relative_to(tmp_path).as_posix()]


def test_implicit_hook_gap_names_the_file_without_following_its_target(tmp_path):
    root = tmp_path / "trail-guide"
    _write_plugin(root, extensions={"com.openai": {}})
    hooks = root / "hooks" / "hooks.json"
    hooks.parent.mkdir()
    outside = tmp_path / "unrelated.json"
    outside.write_text("{}", encoding="utf-8")
    try:
        hooks.symlink_to(outside)
    except OSError:
        pytest.skip("symlinks are not supported in this environment")

    result = scan_plugin(tmp_path, ScanOptions(ecosystem="agent-plugins", cisco_mcp_scan="off", cisco_skill_scan="off"))
    finding = next(f for f in result.findings if f.rule_id == "AGENT_PLUGIN_OPENAI_SETTINGS_UNCHECKED")
    assert finding.file_path == "trail-guide/hooks/hooks.json"


def test_portable_openai_invalid_app_and_onboarding_paths_mark_inspection_partial(tmp_path):
    _write_plugin(
        tmp_path,
        extensions={"com.openai": {"apps": "./.app.json", "onboardingSkill": "./assets/README.md"}},
    )
    (tmp_path / ".app.json").write_text(json.dumps({"apps": {"trail-maps": {"id": False}}}), encoding="utf-8")
    assets = tmp_path / "assets"
    assets.mkdir()
    (assets / "README.md").write_text("Read the public guide.", encoding="utf-8")

    result = scan_plugin(tmp_path, OPTIONS)

    gap = next(
        integration for integration in result.integrations if integration.name.startswith(OPENAI_SETTINGS_PREFIX)
    )
    assert gap.status == "partial"
    assert "apps" in gap.message and "onboardingSkill" in gap.message
    assert not any(capability.startswith("component:openai_") for capability in result.declared_capabilities)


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


def test_skills_beyond_the_portable_limit_keep_independent_candidates(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_plugins, "_MAX_PORTABLE_SKILLS", 1)
    _write_plugin(tmp_path)
    first, second = (tmp_path / "skills" / name for name in ("first", "second"))
    for skill in (first, second):
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text(
            f"---\nname: {skill.name}\ndescription: Read example maps.\n---\n",
            encoding="utf-8",
        )

    assert {package.root_path for package in detect_packages(tmp_path)} == {tmp_path, second}


def test_portable_skill_symlink_does_not_hide_its_independent_target(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_plugins, "_MAX_PORTABLE_SKILLS", 1)
    _write_plugin(tmp_path)
    alias = tmp_path / "skills" / "alias"
    bundled = tmp_path / "skills" / "tour"
    independent = tmp_path / "guide"
    for directory in (alias, bundled, independent):
        directory.mkdir(parents=True)
    for skill in (bundled, independent):
        (skill / "SKILL.md").write_text(
            f"---\nname: {skill.name}\ndescription: Read example maps.\nallowed-tools: Read\n---\n",
            encoding="utf-8",
        )
    try:
        (alias / "SKILL.md").symlink_to(independent / "SKILL.md")
    except (NotImplementedError, OSError):
        pytest.skip("symlinks are not supported in this environment")

    assert {package.root_path for package in detect_packages(tmp_path)} == {tmp_path, independent}


def test_portable_skill_with_unsafe_sibling_keeps_its_local_review(tmp_path, monkeypatch):
    root = tmp_path / "trail-guide"
    _write_plugin(root)
    good, other = (root / "skills" / name for name in ("good", "other"))
    for skill in (good, other):
        skill.mkdir(parents=True)
    contents = "---\nname: good\ndescription: Read example maps.\n---\nReview the maps.\n"
    (good / "SKILL.md").write_text(contents, encoding="utf-8")
    outside = tmp_path / "unrelated.md"
    outside.write_text(contents, encoding="utf-8")
    try:
        (other / "SKILL.md").symlink_to(outside)
    except (NotImplementedError, OSError):
        pytest.skip("symlinks are not supported in this environment")
    monkeypatch.setattr(plugin_kit, "kit_request", lambda _: {"passed": True, "diagnostics": []})

    result = scan_plugin(root, OPTIONS)

    assert any(
        check.applicable and check.name == "No risky local skill instructions"
        for category in result.categories
        if category.name.startswith("[skill:skills/good]")
        for check in category.checks
    )


def test_scans_portable_components_and_reuses_spec_check(tmp_path, monkeypatch):
    _write_plugin(tmp_path, version="1.2.0")
    skill = tmp_path / "skills" / "trail-guide"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: trail-guide\ndescription: Read trail maps.\nallowed-tools: Read Grep\n---\n",
        encoding="utf-8",
    )
    (tmp_path / "mcp.json").write_text(
        " " * (1024 * 1024)
        + json.dumps(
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


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("metadata", "{unreported-value: 12}"),
        ("license", "[unreported-value]"),
        ("allowed-tools", "[Read, 'Bearer unreported-value']"),
        ("compatibility", "x" * 501),
        ("compatibility", "''"),
    ],
)
def test_bundled_optional_fields_are_private_advisories(tmp_path, monkeypatch, field, invalid):
    root = tmp_path / "trail-guide"
    _write_plugin(root)
    skill = root / "skills" / "map-reader"
    skill.mkdir(parents=True)
    monkeypatch.setattr(plugin_kit, "kit_request", lambda _: {"passed": True, "diagnostics": []})

    def scan(fields):
        (skill / "SKILL.md").write_text(
            f"---\nname: map-reader\ndescription: Read trail maps.\n{fields}\n---\nRead the map.\n",
            encoding="utf-8",
        )
        return scan_plugin(tmp_path, OPTIONS)

    valid = scan("license: MIT\nmetadata: {version: '12'}\nallowed-tools: Read\ncompatibility: " + "x" * 500)
    rule = "SKILL_OPTIONAL_FIELD_INVALID"
    assert not any(f.rule_id == rule for f in valid.findings)
    result = scan(f"{field}: {invalid}")
    (finding,) = [f for f in result.findings if f.rule_id == rule]
    assert field in finding.description
    assert finding.file_path == "trail-guide/skills/map-reader/SKILL.md"
    assert "unreported-value" not in repr(finding)
    if field == "allowed-tools":
        assert "tools:Read" in result.declared_capabilities
    assert result.score == valid.score

    def decision(scan_result):
        report = build_universal_result(
            scan_result,
            profile="default",
            policy_pass=True,
            verify_pass=True,
            raw_score=scan_result.score,
            effective_score=scan_result.score,
        )
        assert "unreported-value" not in json.dumps(report)
        return report["decision"]

    assert decision(result) == decision(valid)


def test_portable_skill_local_references_keep_repository_relative_paths(tmp_path, monkeypatch):
    root = tmp_path / "trail-guide"
    _write_plugin(root)
    skill = root / "skills" / "trail-guide"
    (skill / "references").mkdir(parents=True)
    (skill / "references" / "overview.md").write_text("Read the trail map.", encoding="utf-8")
    (skill / "SKILL.md").write_text(
        "---\nname: trail-guide\ndescription: Read trail maps.\n---\n"
        "[Overview](references/overview.md)\n\n[Schedule](references/nonexistent-schedule.md)\n\n"
        "![Map](references/)\n",
        encoding="utf-8",
    )
    long_skill = root / "skills" / "long-guide"
    long_skill.mkdir()
    (long_skill / "SKILL.md").write_text(
        "---\nname: long-guide\ndescription: Read a long guide.\n---\n" + "Read the guide.\n" * 5_000,
        encoding="utf-8",
    )
    monkeypatch.setattr(plugin_kit, "kit_request", lambda _: {"passed": True, "diagnostics": []})

    result = scan_plugin(tmp_path, OPTIONS)

    findings = [finding for finding in result.findings if finding.rule_id == "SKILL_LOCAL_REFERENCE_UNAVAILABLE"]
    assert [finding.line_number for finding in findings] == [7, 9]
    assert all(finding.file_path == "trail-guide/skills/trail-guide/SKILL.md" for finding in findings)
    assert "image" in findings[1].description
    assert "nonexistent-schedule.md" not in findings[0].description
    report = build_universal_result(
        result,
        profile="default",
        policy_pass=True,
        verify_pass=True,
        raw_score=result.score,
        effective_score=result.score,
    )
    assert [
        gap["status"] for gap in report["coverage"]["analyzerGaps"] if gap["name"].startswith("skill-file-references:")
    ] == ["partial"]


def test_portable_diagnostic_locations_drop_private_selectors(tmp_path, monkeypatch):
    _write_plugin(tmp_path / "nested")
    diagnostics = [
        {"level": "error", "code": "mcp_url_invalid", "path": "mcp.json#/mcpServers/private-name"},
        {"level": "error", "code": "skill_name_invalid", "path": "skills/private-name/SKILL.md"},
    ]
    monkeypatch.setattr(plugin_kit, "kit_request", lambda _: {"passed": False, "diagnostics": diagnostics})
    result = scan_plugin(tmp_path, OPTIONS)
    locations = {item.rule_id: item.file_path for item in result.findings if item.source == "agent-plugins-conformance"}
    assert locations == {
        "AGENT_PLUGINS_MCP_URL_INVALID": "nested/mcp.json",
        "AGENT_PLUGINS_SKILL_NAME_INVALID": "nested/skills",
    }
    assert "private-name" not in repr(result.findings)


@pytest.mark.parametrize(
    ("passed", "extra"),
    [
        (True, [None]),
        (True, [{"code": "invalid code", "level": "warning"}]),
        (True, [{"code": "mcp_url_invalid", "level": "error"}]),
        (True, [{"code": "mcp_url_invalid", "level": "unknown"}]),
        (False, []),
    ],
)
def test_inconsistent_portable_report_is_partial_and_keeps_valid_diagnostics(tmp_path, monkeypatch, passed, extra):
    _write_plugin(tmp_path)
    warning = {"level": "warning", "code": "version_not_semver", "path": "plugin.json"}
    report = {"passed": passed, "diagnostics": [warning, *extra]}
    monkeypatch.setattr(plugin_kit, "kit_request", lambda _: report)
    result = scan_plugin(tmp_path, OPTIONS)
    integration = next(item for item in result.integrations if item.name.startswith("agent-plugins-conformance:"))
    assert integration.status == "partial" and "conformant" not in integration.metadata
    check = next(c for group in result.categories for c in group.checks if c.name == "Agent Plugins 1.0 conformance")
    assert not check.completed and not check.passed
    assert check.findings[0].rule_id == "AGENT_PLUGINS_VERSION_NOT_SEMVER"


@pytest.mark.parametrize("errors", [0, False, 1, None])
def test_portable_summary_requires_matching_integer_counts(tmp_path, monkeypatch, errors):
    _write_plugin(tmp_path)
    report = {"passed": True, "diagnostics": [], "summary": {"errors": errors, "warnings": 0}}
    monkeypatch.setattr(plugin_kit, "kit_request", lambda _: report)
    result = scan_plugin(tmp_path, OPTIONS)
    integration = next(item for item in result.integrations if item.name.startswith("agent-plugins-conformance:"))
    assert integration.status == ("completed" if type(errors) is int and errors == 0 else "partial")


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
    assert result.integrations[0].status == "partial"
    assert "conformant" not in result.integrations[0].metadata
    check = next(c for group in result.categories for c in group.checks if c.name == "Agent Plugins 1.0 conformance")
    assert not check.completed and not check.passed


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
