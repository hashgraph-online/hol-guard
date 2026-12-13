"""Tests for operational-security checks."""

import json
import tempfile
from pathlib import Path

from codex_plugin_scanner.checks.operational_security import (
    NPM_INSTALL_SCRIPT_CHECK,
    check_dependabot_configured,
    check_dependency_lockfiles,
    check_npm_install_scripts,
    run_operational_security_checks,
)
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin


def _write_file(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_operational_checks_not_applicable_without_surface():
    with tempfile.TemporaryDirectory() as tmpdir:
        results = run_operational_security_checks(Path(tmpdir))
        assert sum(check.points for check in results) == 0
        assert sum(check.max_points for check in results) == 0


def test_operational_scan_reports_npm_install_scripts_without_exposing_commands(tmp_path: Path):
    _write_file(tmp_path / "mcp.json", '{"mcpServers":{"example":{"url":"https://example.test/mcp"}}}')
    _write_file(tmp_path / "package.json", '{"scripts":{"test":"echo unit"}}')
    baseline = scan_plugin(tmp_path)
    _write_file(
        tmp_path / "package.json",
        json.dumps(
            {
                "scripts": {
                    "postinstall": "echo fixture-private-command",
                    "prepare": "echo build",
                    "test": "echo unit",
                },
            }
        ),
    )

    result = scan_plugin(tmp_path)
    (check,) = (
        check for category in result.categories for check in category.checks if check.name == NPM_INSTALL_SCRIPT_CHECK
    )

    assert check.completed and check.passed and check.max_points == 0
    assert result.score == baseline.score
    (finding,) = check.findings
    assert finding.rule_id == "NPM_INSTALL_LIFECYCLE_SCRIPTS"
    assert finding.severity.value == "info"
    assert finding.file_path == "package.json"
    assert "postinstall, prepare" in finding.description
    assert "fixture-private-command" not in repr(check)
    assert "echo unit" not in repr(check)


def test_npm_install_script_check_reports_partial_data_and_keeps_known_hooks(tmp_path: Path):
    _write_file(tmp_path / "package.json", '{"scripts":{"install":false,"prepare":"echo build"}}')

    check = check_npm_install_scripts(tmp_path)

    assert check.applicable and not check.completed
    (finding,) = check.findings
    assert "prepare" in finding.description


def test_repository_report_includes_child_npm_install_script_evidence(tmp_path: Path) -> None:
    _write_file(
        tmp_path / ".agents/plugins/marketplace.json",
        '{"name":"repo","plugins":[{"name":"demo","source":{"source":"local","path":"./demo"}}]}',
    )
    _write_file(tmp_path / "demo/.codex-plugin/plugin.json", '{"name":"demo","version":"1.0.0"}')
    _write_file(tmp_path / "package.json", '{"name":"repo"}')
    manifest = tmp_path / "demo/package.json"
    _write_file(manifest, '{"scripts":{"postinstall":"echo fixture-command"}}')
    options = ScanOptions(ecosystem="codex", cisco_mcp_scan="off", cisco_skill_scan="off")

    result = scan_plugin(tmp_path, options)
    assert result.scope == "repository"
    (finding,) = [item for item in result.findings if item.rule_id == "NPM_INSTALL_LIFECYCLE_SCRIPTS"]
    assert finding.file_path == "demo/package.json"
    report = build_json_payload(result)
    assert "fixture-command" not in json.dumps(report)
    coverage = report["universal"]["coverage"]

    _write_file(manifest, '{"scripts":{"postinstall":false}}')
    partial = build_json_payload(scan_plugin(tmp_path, options))["universal"]["coverage"]
    assert partial["applicableCheckCount"] == coverage["applicableCheckCount"]
    assert partial["completedCheckCount"] == coverage["completedCheckCount"] - 1


def test_npm_install_script_check_rejects_symlinked_manifest(tmp_path: Path):
    _write_file(tmp_path / "other.json", '{"scripts":{"install":"echo outside-scan"}}')
    (tmp_path / "package.json").symlink_to("other.json")

    check = check_npm_install_scripts(tmp_path)

    assert check.applicable and not check.completed and not check.findings


def test_operational_checks_pass_for_hardened_workflows():
    with tempfile.TemporaryDirectory() as tmpdir:
        plugin_dir = Path(tmpdir)
        _write_file(
            plugin_dir / ".github" / "workflows" / "ci.yml",
            """
            on:
              pull_request:
              push:
                branches: [main]
            jobs:
              test:
                permissions:
                  contents: read
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
            """,
        )
        _write_file(
            plugin_dir / ".github" / "dependabot.yml",
            """
            version: 2
            updates:
              - package-ecosystem: "github-actions"
                directory: "/"
                schedule:
                  interval: "weekly"
            """,
        )
        _write_file(plugin_dir / "package.json", '{"name": "fixture", "version": "1.0.0"}')
        _write_file(
            plugin_dir / "package-lock.json",
            '{"name":"fixture","lockfileVersion":3,"packages":{"":{"name":"fixture","version":"1.0.0"}}}',
        )

        results = run_operational_security_checks(plugin_dir)

        assert all(check.passed for check in results)
        assert sum(check.points for check in results) == 20
        assert sum(check.max_points for check in results) == 20


def test_operational_checks_flag_common_workflow_risks():
    with tempfile.TemporaryDirectory() as tmpdir:
        plugin_dir = Path(tmpdir)
        _write_file(
            plugin_dir / ".github" / "workflows" / "ci.yml",
            """
            on:
              pull_request_target:
            permissions: write-all
            jobs:
              test:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v5
                    with:
                      ref: ${{ github.event.pull_request.head.sha }}
            """,
        )
        _write_file(plugin_dir / "package.json", '{"name": "fixture", "version": "1.0.0"}')

        results = run_operational_security_checks(plugin_dir)
        names = {check.name: check for check in results}

        assert names["Third-party GitHub Actions pinned to SHAs"].passed is False
        finding = names["Third-party GitHub Actions pinned to SHAs"].findings[0]
        assert (finding.file_path, finding.line_number) == (".github/workflows/ci.yml", 9)
        assert names["No write-all GitHub Actions permissions"].passed is False
        assert names["No privileged untrusted checkout patterns"].passed is False
        assert names["Dependabot configured for automation surfaces"].passed is False
        assert names["Dependency manifests have lockfiles"].passed is False


def test_dependabot_accepts_single_quoted_github_actions_ecosystem():
    with tempfile.TemporaryDirectory() as tmpdir:
        plugin_dir = Path(tmpdir)
        _write_file(
            plugin_dir / ".github" / "workflows" / "ci.yml",
            """
            on:
              push:
            jobs:
              test:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
            """,
        )
        _write_file(
            plugin_dir / ".github" / "dependabot.yml",
            """
            version: 2
            updates:
              - package-ecosystem: 'github-actions'
                directory: "/"
                schedule:
                  interval: weekly
            """,
        )

        result = check_dependabot_configured(plugin_dir)

        assert result.passed is True
        assert result.points == 3


def test_dependency_lockfiles_accept_pinned_requirements_with_pyproject():
    with tempfile.TemporaryDirectory() as tmpdir:
        plugin_dir = Path(tmpdir)
        _write_file(plugin_dir / "pyproject.toml", '[project]\nname = "fixture"\nversion = "1.0.0"\n')
        _write_file(plugin_dir / "requirements.txt", "requests==2.32.3\nrich==13.9.4\n")

        result = check_dependency_lockfiles(plugin_dir)

        assert result.passed is True
        assert result.points == 3
