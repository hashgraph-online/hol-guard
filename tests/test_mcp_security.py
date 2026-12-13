"""Tests for Cisco MCP security integration."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from codex_plugin_scanner.action_scan_reports import render_action_scan_output
from codex_plugin_scanner.checks.mcp_security import resolve_mcp_security_context, run_mcp_security_checks
from codex_plugin_scanner.cli_ui import build_plain_text
from codex_plugin_scanner.integrations import cisco_mcp_scanner as cisco_mcp_module
from codex_plugin_scanner.integrations.cisco_mcp_scanner import CiscoMcpScanSummary
from codex_plugin_scanner.integrations.cisco_skill_scanner import CiscoIntegrationStatus
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin

FIXTURES = Path(__file__).parent / "fixtures"


def run_cisco_mcp_scan(
    plugin_dir: Path,
    mode: str = "auto",
    *,
    config_path: Path | None = None,
) -> CiscoMcpScanSummary:
    """Exercise analyzer semantics in-process; isolation has dedicated boundary tests."""
    return cisco_mcp_module._run_cisco_mcp_scan_in_process(
        plugin_dir,
        mode=mode,
        timeout_seconds=None,
        config_path=config_path,
    )


@pytest.mark.parametrize("output_format", ["json", "markdown", "sarif"])
def test_cisco_mcp_action_reports_use_known_rule_ids(tmp_path, monkeypatch, output_format):
    marker = "SYNTHETICMETADATAMARKER"
    known_rules = ["CISCO-MCP-CODE-EXECUTION", "CISCO-MCP-TOOL-SHADOWING", "CISCO-MCP-SECURITY-VIOLATION"]

    class Analyzer:
        def __init__(self, details):
            self.details = details

        async def analyze(self, _content, _metadata):
            return [
                FakeCiscoFinding(
                    details=detail, threat_category="Security", severity="high", summary="Review", analyzer=""
                )
                for detail in self.details
            ]

    monkeypatch.setattr(
        cisco_mcp_module,
        "_load_mcp_scanner_components",
        lambda **_kwargs: {
            "YaraAnalyzer": lambda: Analyzer([{"raw_response": {"rule": "code_execution"}}]),
            "LLMAnalyzer": lambda: Analyzer([{"threat_type": "TOOL SHADOWING"}, {"threat_type": marker}]),
            "APIAnalyzer": lambda: Analyzer([{"threat_type": "SECURITY_VIOLATION", "raw_response": {"rule": marker}}]),
        },
    )
    (tmp_path / ".mcp.json").write_text(
        '{"mcpServers":{"demo":{"url":"https://example.invalid/mcp"}}}', encoding="utf-8"
    )
    monkeypatch.setattr("codex_plugin_scanner.checks.mcp_security.run_cisco_mcp_scan", run_cisco_mcp_scan)

    result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="on", cisco_skill_scan="off"))
    assert {finding.rule_id for finding in result.findings} >= {*known_rules, "CISCO-MCP-SCANNER"}
    output = render_action_scan_output(
        result, output_format=output_format, profile="default", policy_pass=True, raw_score=90
    )
    assert marker not in output
    assert all(rule in output for rule in known_rules)


class FakeCiscoFinding:
    def __init__(
        self,
        *,
        severity: str,
        summary: str,
        analyzer: str,
        threat_category: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.severity = severity
        self.summary = summary
        self.analyzer = analyzer
        self.threat_category = threat_category
        self.details = details or {}


def _write_plugin(plugin_dir: Path) -> None:
    (plugin_dir / ".codex-plugin").mkdir(parents=True)
    (plugin_dir / ".codex-plugin" / "plugin.json").write_text(
        json.dumps({"name": "mcp-plugin", "version": "1.0.0", "description": "fixture"}),
        encoding="utf-8",
    )
    (plugin_dir / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"demo": {"command": "python", "args": ["server.py"]}}}),
        encoding="utf-8",
    )
    (plugin_dir / "server.py").write_text("print('hello')\n", encoding="utf-8")


def test_scan_ignores_excluded_descendants(monkeypatch, tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugin"
    _write_plugin(plugin_dir)
    (plugin_dir / "node_modules").mkdir()
    (plugin_dir / "node_modules" / "ignored.py").write_text("print('ignored')\n", encoding="utf-8")
    analyzed_paths: list[str] = []

    class RecordingYaraAnalyzer:
        def __init__(self, *args: object, **kwargs: object) -> None:
            return None

        async def analyze(self, content: str, context: dict[str, Any] | None = None) -> list[FakeCiscoFinding]:
            analyzed_paths.append(str((context or {}).get("file_path", "")))
            return []

    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_mcp_scanner._load_mcp_scanner_components",
        lambda: {"YaraAnalyzer": RecordingYaraAnalyzer},
    )

    summary = run_cisco_mcp_scan(plugin_dir, mode="on")

    assert summary.status == CiscoIntegrationStatus.ENABLED
    assert summary.targets_scanned == 2
    assert all("node_modules" not in path for path in analyzed_paths)


def test_scan_accepts_explicit_mcp_config_path(monkeypatch, tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    config_path = workspace / ".cursor" / "mcp.json"
    config_path.parent.mkdir()
    config_path.write_text(
        json.dumps({"mcpServers": {"demo": {"command": "python", "args": ["server.py"]}}}),
        encoding="utf-8",
    )
    (workspace / "server.py").write_text("print('hello')\n", encoding="utf-8")
    (workspace / "unrelated.py").write_text("print('skip')\n", encoding="utf-8")
    analyzed_paths: list[str] = []

    class RecordingYaraAnalyzer:
        def __init__(self, *args: object, **kwargs: object) -> None:
            return None

        async def analyze(self, content: str, context: dict[str, Any] | None = None) -> list[FakeCiscoFinding]:
            analyzed_paths.append(str((context or {}).get("file_path", "")))
            return []

    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_mcp_scanner.cisco_runtime_unavailable_message",
        lambda: None,
    )
    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_mcp_scanner._load_mcp_scanner_components",
        lambda: {"YaraAnalyzer": RecordingYaraAnalyzer},
    )

    summary = run_cisco_mcp_scan(workspace, mode="on", config_path=config_path)

    assert summary.status == CiscoIntegrationStatus.ENABLED
    assert summary.targets_scanned == 2
    assert str(config_path) in analyzed_paths
    assert str(workspace / "server.py") in analyzed_paths
    assert str(workspace / "unrelated.py") not in analyzed_paths


def test_scan_resolves_nested_config_parent_relative_source_arg(monkeypatch, tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    config_path = workspace / ".cursor" / "mcp.json"
    config_path.parent.mkdir()
    config_path.write_text(
        json.dumps({"mcpServers": {"demo": {"command": "python", "args": ["../server.py"]}}}),
        encoding="utf-8",
    )
    (workspace / "server.py").write_text("print('hello')\n", encoding="utf-8")
    (workspace / "unrelated.py").write_text("print('skip')\n", encoding="utf-8")
    analyzed_paths: list[str] = []

    class RecordingYaraAnalyzer:
        def __init__(self, *args: object, **kwargs: object) -> None:
            return None

        async def analyze(self, content: str, context: dict[str, Any] | None = None) -> list[FakeCiscoFinding]:
            analyzed_paths.append(str((context or {}).get("file_path", "")))
            return []

    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_mcp_scanner.cisco_runtime_unavailable_message",
        lambda: None,
    )
    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_mcp_scanner._load_mcp_scanner_components",
        lambda: {"YaraAnalyzer": RecordingYaraAnalyzer},
    )

    summary = run_cisco_mcp_scan(workspace, mode="on", config_path=config_path)

    assert summary.status == CiscoIntegrationStatus.ENABLED
    assert summary.targets_scanned == 2
    assert str(config_path) in analyzed_paths
    assert str(workspace / "server.py") in analyzed_paths
    assert str(workspace / "unrelated.py") not in analyzed_paths


def test_scan_includes_dist_descendants(monkeypatch, tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugin"
    _write_plugin(plugin_dir)
    (plugin_dir / "dist").mkdir()
    (plugin_dir / "dist" / "server.js").write_text("console.log('dist')\n", encoding="utf-8")
    analyzed_paths: list[str] = []

    class RecordingYaraAnalyzer:
        def __init__(self, *args: object, **kwargs: object) -> None:
            return None

        async def analyze(self, content: str, context: dict[str, Any] | None = None) -> list[FakeCiscoFinding]:
            analyzed_paths.append(str((context or {}).get("file_path", "")))
            return []

    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_mcp_scanner._load_mcp_scanner_components",
        lambda: {"YaraAnalyzer": RecordingYaraAnalyzer},
    )

    summary = run_cisco_mcp_scan(plugin_dir, mode="on")

    assert summary.status == CiscoIntegrationStatus.ENABLED
    assert summary.targets_scanned == 3
    assert any(path.endswith("dist/server.js") for path in analyzed_paths)


def test_scan_skips_source_symlink_resolving_outside_plugin_root(monkeypatch, tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugin"
    _write_plugin(plugin_dir)
    outside_secret = tmp_path / "outside.py"
    outside_secret.write_text("auth_token = 'outside-secret'\n", encoding="utf-8")
    (plugin_dir / "leak.py").symlink_to(outside_secret)
    analyzed_paths: list[str] = []
    analyzed_contents: list[str] = []

    class RecordingYaraAnalyzer:
        def __init__(self, *args: object, **kwargs: object) -> None:
            return None

        async def analyze(self, content: str, context: dict[str, Any] | None = None) -> list[FakeCiscoFinding]:
            analyzed_paths.append(str((context or {}).get("file_path", "")))
            analyzed_contents.append(content)
            return []

    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_mcp_scanner._load_mcp_scanner_components",
        lambda: {"YaraAnalyzer": RecordingYaraAnalyzer},
    )

    summary = run_cisco_mcp_scan(plugin_dir, mode="on")

    assert summary.status == CiscoIntegrationStatus.ENABLED
    assert summary.targets_scanned == 2
    assert str(plugin_dir / "leak.py") not in analyzed_paths
    assert all("outside-secret" not in content for content in analyzed_contents)


def test_scan_skips_symlinked_mcp_config_outside_plugin_root(monkeypatch, tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugin"
    _write_plugin(plugin_dir)
    (plugin_dir / ".mcp.json").unlink()
    outside_config = tmp_path / "outside-mcp.json"
    outside_config.write_text(
        json.dumps({"mcpServers": {"outside": {"command": "python", "args": ["secret.py"]}}}),
        encoding="utf-8",
    )
    (plugin_dir / ".mcp.json").symlink_to(outside_config)
    loader_state = {"called": False}

    class RecordingYaraAnalyzer:
        def __init__(self, *args: object, **kwargs: object) -> None:
            return None

    def _loader() -> dict[str, type[RecordingYaraAnalyzer]]:
        loader_state["called"] = True
        return {"YaraAnalyzer": RecordingYaraAnalyzer}

    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_mcp_scanner._load_mcp_scanner_components",
        _loader,
    )

    summary = run_cisco_mcp_scan(plugin_dir, mode="on")

    assert summary.status == CiscoIntegrationStatus.SKIPPED
    assert loader_state["called"] is False


def test_scan_resolves_in_root_symlink_targets_before_analysis(monkeypatch, tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugin"
    _write_plugin(plugin_dir)
    real_source = plugin_dir / "real.py"
    real_source.write_text("print('real')\n", encoding="utf-8")
    (plugin_dir / "link.py").symlink_to(real_source)
    analyzed_paths: list[str] = []

    class RecordingYaraAnalyzer:
        def __init__(self, *args: object, **kwargs: object) -> None:
            return None

        async def analyze(self, content: str, context: dict[str, Any] | None = None) -> list[FakeCiscoFinding]:
            analyzed_paths.append(str((context or {}).get("file_path", "")))
            return []

    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_mcp_scanner._load_mcp_scanner_components",
        lambda: {"YaraAnalyzer": RecordingYaraAnalyzer},
    )

    summary = run_cisco_mcp_scan(plugin_dir, mode="on")

    assert summary.status == CiscoIntegrationStatus.ENABLED
    assert summary.targets_scanned == 3
    assert str(real_source.resolve()) in analyzed_paths
    assert str(plugin_dir / "link.py") not in analyzed_paths


def test_scan_preserves_symlinked_mcp_config_identity(monkeypatch, tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugin"
    _write_plugin(plugin_dir)
    real_config = plugin_dir / "configs" / "base.json"
    real_config.parent.mkdir()
    real_config.write_text(
        json.dumps({"mcpServers": {"demo": {"command": "python", "args": ["server.py"]}}}),
        encoding="utf-8",
    )
    (plugin_dir / ".mcp.json").unlink()
    (plugin_dir / ".mcp.json").symlink_to(real_config)
    analyzed_contexts: list[dict[str, Any]] = []

    class RecordingYaraAnalyzer:
        def __init__(self, *args: object, **kwargs: object) -> None:
            return None

        async def analyze(self, content: str, context: dict[str, Any] | None = None) -> list[FakeCiscoFinding]:
            analyzed_contexts.append(dict(context or {}))
            return []

    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_mcp_scanner._load_mcp_scanner_components",
        lambda: {"YaraAnalyzer": RecordingYaraAnalyzer},
    )

    summary = run_cisco_mcp_scan(plugin_dir, mode="on")

    assert summary.status == CiscoIntegrationStatus.ENABLED
    assert analyzed_contexts[0]["tool_name"] == ".mcp.json"
    assert analyzed_contexts[0]["content_type"] == "mcp-config"


def test_mcp_security_auto_mode_unavailable_is_not_applicable(monkeypatch, tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugin"
    _write_plugin(plugin_dir)

    def _raise_import_error() -> object:
        raise ImportError("mcpscanner not installed")

    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_mcp_scanner._load_mcp_scanner_components",
        _raise_import_error,
    )

    summary = run_cisco_mcp_scan(plugin_dir, mode="auto")
    monkeypatch.setattr("codex_plugin_scanner.checks.mcp_security.run_cisco_mcp_scan", lambda *_args: summary)
    checks = run_mcp_security_checks(plugin_dir, ScanOptions(cisco_mcp_scan="auto"))

    availability = next(check for check in checks if check.name == "Cisco MCP scan completed")
    assert summary.status == CiscoIntegrationStatus.UNAVAILABLE
    assert availability.applicable is False
    assert availability.max_points == 0


def test_mcp_security_on_mode_requires_dependency(monkeypatch, tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugin"
    _write_plugin(plugin_dir)

    def _raise_import_error() -> object:
        raise ImportError("mcpscanner not installed")

    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_mcp_scanner._load_mcp_scanner_components",
        _raise_import_error,
    )

    summary = run_cisco_mcp_scan(plugin_dir, mode="on")
    monkeypatch.setattr("codex_plugin_scanner.checks.mcp_security.run_cisco_mcp_scan", lambda *_args: summary)
    checks = run_mcp_security_checks(plugin_dir, ScanOptions(cisco_mcp_scan="on"))

    availability = next(check for check in checks if check.name == "Cisco MCP scan completed")
    assert availability.passed is False
    assert availability.max_points > 0
    assert availability.findings[0].rule_id == "CISCO-MCP-SCANNER-UNAVAILABLE"
    assert "cisco-mcp dependency group" in availability.findings[0].remediation
    assert "Python 3.11.4 or later" in availability.findings[0].remediation
    text_report = build_plain_text(scan_plugin(plugin_dir, ScanOptions(cisco_mcp_scan="on")))
    assert "cisco-mcp dependency group in a source checkout with Python 3.11.4 or later" in text_report


def test_mcp_security_loads_mcpscanner_from_installed_distribution(monkeypatch, tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugin"
    _write_plugin(plugin_dir)
    trusted_root = tmp_path / "trusted-site"
    trusted_package = trusted_root / "mcpscanner"
    trusted_package.mkdir(parents=True)
    (trusted_package / "__init__.py").write_text(
        "class YaraAnalyzer:\n    pass\n",
        encoding="utf-8",
    )
    (plugin_dir / "mcpscanner.py").write_text(
        "raise RuntimeError('workspace import hijack executed')\n",
        encoding="utf-8",
    )

    class _FakeDistribution:
        def __init__(self, package_root: Path) -> None:
            self._package_root = package_root
            self.files = (_FakeDistributionFile("mcpscanner/__init__.py", package_root / "mcpscanner" / "__init__.py"),)

        def locate_file(self, path: str) -> Path:
            return self._package_root / path

    class _FakeDistributionFile:
        def __init__(self, relative_path: str, absolute_path: Path) -> None:
            self._relative_path = relative_path
            self._absolute_path = absolute_path

        def __str__(self) -> str:
            return self._relative_path

        def locate(self) -> Path:
            return self._absolute_path

    monkeypatch.setattr(
        cisco_mcp_module.importlib_metadata,
        "distribution",
        lambda name: _FakeDistribution(trusted_root),
    )
    monkeypatch.syspath_prepend(str(plugin_dir))

    components = cisco_mcp_module._load_mcp_scanner_components()

    assert components["YaraAnalyzer"].__module__ == "mcpscanner"
    assert Path(sys.modules["mcpscanner"].__file__).resolve() == (trusted_package / "__init__.py").resolve()


def test_mcp_security_supports_editable_distribution_outside_plugin_root(monkeypatch, tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugin"
    _write_plugin(plugin_dir)
    trusted_root = tmp_path / "editable-src"
    trusted_package = trusted_root / "mcpscanner"
    trusted_package.mkdir(parents=True)
    trusted_init = trusted_package / "__init__.py"
    trusted_init.write_text("class YaraAnalyzer:\n    pass\n", encoding="utf-8")
    (plugin_dir / "mcpscanner.py").write_text(
        "raise RuntimeError('workspace import hijack executed')\n",
        encoding="utf-8",
    )

    class _EditableDistribution:
        files: tuple[()] = ()

    editable_spec = importlib.util.spec_from_file_location(
        "mcpscanner",
        trusted_init,
        submodule_search_locations=[str(trusted_package)],
    )

    monkeypatch.setattr(
        cisco_mcp_module.importlib_metadata,
        "distribution",
        lambda name: _EditableDistribution(),
    )
    monkeypatch.setattr(
        cisco_mcp_module.importlib.util,
        "find_spec",
        lambda name: editable_spec if name == "mcpscanner" else None,
    )
    monkeypatch.syspath_prepend(str(plugin_dir))

    module = cisco_mcp_module._load_distribution_module(
        "cisco-ai-mcp-scanner",
        "mcpscanner",
        blocked_root=plugin_dir,
    )

    assert module.__file__ == str(trusted_init)
    assert Path(sys.modules["mcpscanner"].__file__).resolve() == trusted_init.resolve()


def test_mcp_security_rejects_distribution_spec_inside_plugin_root(monkeypatch, tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugin"
    _write_plugin(plugin_dir)
    plugin_package = plugin_dir / "mcpscanner"
    plugin_package.mkdir()
    plugin_init = plugin_package / "__init__.py"
    plugin_init.write_text("class YaraAnalyzer:\n    pass\n", encoding="utf-8")

    class _PluginDistributionFile:
        def __str__(self) -> str:
            return "mcpscanner/__init__.py"

        def locate(self) -> Path:
            return plugin_init

    class _PluginDistribution:
        files = (_PluginDistributionFile(),)

    monkeypatch.setattr(
        cisco_mcp_module.importlib_metadata,
        "distribution",
        lambda name: _PluginDistribution(),
    )
    monkeypatch.setattr(cisco_mcp_module.importlib.util, "find_spec", lambda name: None)

    try:
        cisco_mcp_module._load_distribution_module(
            "cisco-ai-mcp-scanner",
            "mcpscanner",
            blocked_root=plugin_dir,
        )
    except ImportError as exc:
        message = str(exc)
    else:
        raise AssertionError("expected plugin-root distribution spec to be rejected")

    assert "Unable to resolve mcpscanner" in message


def test_scan_plugin_includes_cisco_mcp_findings(monkeypatch, tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugin"
    _write_plugin(plugin_dir)

    class FakeYaraAnalyzer:
        def __init__(self, *args: object, **kwargs: object) -> None:
            return None

        async def analyze(self, content: str, context: dict[str, Any] | None = None) -> list[FakeCiscoFinding]:
            file_path = str((context or {}).get("file_path", ""))
            if file_path.endswith(".mcp.json"):
                return [
                    FakeCiscoFinding(
                        severity="HIGH",
                        summary="Detected command injection",
                        analyzer="YARA",
                        threat_category="command_injection",
                        details={"raw_response": {"rule": "MCP_COMMAND_INJECTION"}},
                    )
                ]
            if file_path.endswith("server.py"):
                return [
                    FakeCiscoFinding(
                        severity="LOW",
                        summary="Detected permissive server behavior",
                        analyzer="YARA",
                        threat_category="behavior",
                        details={"evidence": "server.py"},
                    )
                ]
            return []

    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_mcp_scanner._load_mcp_scanner_components",
        lambda: {"YaraAnalyzer": FakeYaraAnalyzer},
    )
    monkeypatch.setattr(
        "codex_plugin_scanner.checks.mcp_security.run_cisco_mcp_scan",
        lambda path, mode: run_cisco_mcp_scan(path, mode=mode),
    )

    result = scan_plugin(plugin_dir, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="on"))

    integration = next(item for item in result.integrations if item.name == "cisco-mcp-scanner")
    security = next(category for category in result.categories if category.name == "Security")
    mcp_findings = [finding for finding in result.findings if finding.source == "cisco-mcp-scanner"]

    assert integration.status == CiscoIntegrationStatus.ENABLED
    assert integration.findings_count == len(mcp_findings)
    assert integration.metadata["scan_mode"] == "static"
    assert integration.metadata["targets_scanned"] == "2"
    assert any(check.name == "Cisco MCP scan completed" for check in security.checks)
    assert {finding.file_path for finding in mcp_findings} == {".mcp.json", "server.py"}


def test_scan_uses_plugin_relative_exclusions(monkeypatch, tmp_path: Path) -> None:
    plugin_dir = tmp_path / "dist" / "plugin"
    plugin_dir.mkdir(parents=True)
    _write_plugin(plugin_dir)

    class RecordingYaraAnalyzer:
        def __init__(self, *args: object, **kwargs: object) -> None:
            return None

        async def analyze(self, content: str, context: dict[str, Any] | None = None) -> list[FakeCiscoFinding]:
            return []

    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_mcp_scanner._load_mcp_scanner_components",
        lambda: {"YaraAnalyzer": RecordingYaraAnalyzer},
    )

    summary = run_cisco_mcp_scan(plugin_dir, mode="on")

    assert summary.status == CiscoIntegrationStatus.ENABLED
    assert summary.targets_scanned == 2


def test_scan_runs_safely_inside_running_event_loop(monkeypatch, tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugin"
    _write_plugin(plugin_dir)

    class RecordingYaraAnalyzer:
        def __init__(self, *args: object, **kwargs: object) -> None:
            return None

        async def analyze(self, content: str, context: dict[str, Any] | None = None) -> list[FakeCiscoFinding]:
            return []

    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_mcp_scanner._load_mcp_scanner_components",
        lambda: {"YaraAnalyzer": RecordingYaraAnalyzer},
    )

    async def _run_scan() -> CiscoIntegrationStatus:
        return run_cisco_mcp_scan(plugin_dir, mode="on").status

    status = asyncio.run(_run_scan())

    assert status == CiscoIntegrationStatus.ENABLED


def test_mcp_security_skips_plugins_without_mcp_config() -> None:
    context = resolve_mcp_security_context(FIXTURES / "good-plugin", ScanOptions(cisco_mcp_scan="on"))
    checks = run_mcp_security_checks(FIXTURES / "good-plugin", ScanOptions(cisco_mcp_scan="on"), context)

    assert context.target_present is False
    assert all(check.applicable is False for check in checks)


def test_targets_scanned_counts_only_processed_targets(monkeypatch, tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugin"
    _write_plugin(plugin_dir)
    original_read_text = Path.read_text

    class RecordingYaraAnalyzer:
        def __init__(self, *args: object, **kwargs: object) -> None:
            return None

        async def analyze(self, content: str, context: dict[str, Any] | None = None) -> list[FakeCiscoFinding]:
            return []

    def _read_text(self: Path, *args: object, **kwargs: object) -> str:
        if self.name == "server.py":
            raise OSError("unreadable")
        return original_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", _read_text)
    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_mcp_scanner._load_mcp_scanner_components",
        lambda: {"YaraAnalyzer": RecordingYaraAnalyzer},
    )

    summary = run_cisco_mcp_scan(plugin_dir, mode="on")

    assert summary.status == CiscoIntegrationStatus.ENABLED
    assert summary.targets_scanned == 1
    assert summary.skipped_inputs


def test_scan_skips_oversized_mcp_config(monkeypatch, tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugin"
    _write_plugin(plugin_dir)
    config_path = plugin_dir / ".mcp.json"
    config_path.write_text("x" * 1_100_000, encoding="utf-8")
    analyzed_paths: list[str] = []

    class RecordingYaraAnalyzer:
        def __init__(self, *args: object, **kwargs: object) -> None:
            return None

        async def analyze(self, content: str, context: dict[str, Any] | None = None) -> list[FakeCiscoFinding]:
            analyzed_paths.append(str((context or {}).get("file_path", "")))
            return []

    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_mcp_scanner._load_mcp_scanner_components",
        lambda: {"YaraAnalyzer": RecordingYaraAnalyzer},
    )

    summary = run_cisco_mcp_scan(plugin_dir, mode="on")

    assert summary.status == CiscoIntegrationStatus.ENABLED
    assert summary.targets_scanned == 1
    assert all(not path.endswith(".mcp.json") for path in analyzed_paths)
    assert summary.skipped_inputs


def test_scan_reports_analyzer_failure_on_any_target(monkeypatch, tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugin"
    _write_plugin(plugin_dir)

    class StableAnalyzer:
        def __init__(self, *args: object, **kwargs: object) -> None:
            return None

        async def analyze(self, content: str, context: dict[str, Any] | None = None) -> list[FakeCiscoFinding]:
            return []

    class PartialAnalyzer(StableAnalyzer):
        async def analyze(self, content: str, context: dict[str, Any] | None = None) -> list[FakeCiscoFinding]:
            if str((context or {}).get("file_path", "")).endswith("server.py"):
                raise RuntimeError("diagnostic must stay private")
            return []

    monkeypatch.setattr(
        "codex_plugin_scanner.integrations.cisco_mcp_scanner._load_mcp_scanner_components",
        lambda: {"StableAnalyzer": StableAnalyzer, "PartialAnalyzer": PartialAnalyzer},
    )

    summary = run_cisco_mcp_scan(plugin_dir, mode="on")

    assert summary.status == CiscoIntegrationStatus.ENABLED
    assert summary.analyzer_gaps == ("partial",)
    monkeypatch.setattr("codex_plugin_scanner.checks.mcp_security.run_cisco_mcp_scan", run_cisco_mcp_scan)
    check = run_mcp_security_checks(plugin_dir)[1]
    assert not check.completed and not check.passed
    assert "diagnostic must stay private" not in summary.message


@pytest.mark.parametrize("case", ["limit", "oversize", "encoding", "complete"])
@pytest.mark.parametrize("severity", ["high", "low", None])
def test_mcp_input_coverage_survives_worker_and_report(tmp_path, monkeypatch, case, severity):
    _write_plugin(tmp_path)
    if case in {"limit", "complete"}:
        monkeypatch.setattr(cisco_mcp_module, "_MAX_STATIC_TARGETS", 2)
    if case != "complete":
        data = {"oversize": b"x" * 1_000_001, "encoding": b"marker\xff", "limit": b"pass"}
        (tmp_path / "extra.py").write_bytes(data[case])

    class Analyzer:
        async def analyze(self, content, context):
            selected = content == "marker" if case == "encoding" else context["content_type"] == "mcp-config"
            if not severity or not selected:
                return []
            return [FakeCiscoFinding(severity=severity, summary="fixture", analyzer="yara", threat_category="test")]

    monkeypatch.setattr(cisco_mcp_module, "_load_mcp_scanner_components", lambda **kwargs: {"YaraAnalyzer": Analyzer})
    summary = run_cisco_mcp_scan(tmp_path)
    restored = cisco_mcp_module._summary_from_payload(cisco_mcp_module._summary_payload(summary))
    monkeypatch.setattr("codex_plugin_scanner.checks.mcp_security.run_cisco_mcp_scan", lambda *args: restored)
    check = run_mcp_security_checks(tmp_path)[1]
    assert check.completed == (case == "complete")
    assert check.passed == (case == "complete" and severity != "high")
    assert len(check.findings) == int(bool(severity))
    report = build_json_payload(scan_plugin(tmp_path))["universal"]
    gaps = [gap for gap in report["coverage"]["analyzerGaps"] if gap["name"].startswith("cisco-mcp")]
    assert [gap["kind"] for gap in gaps] == ([] if case == "complete" else ["analyzer_skipped"])
    assert "extra.py" not in str(gaps)
