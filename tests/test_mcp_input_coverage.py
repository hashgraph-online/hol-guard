"""MCP analyzer input coverage and reporting."""

from pathlib import Path
from typing import Any

import pytest

from codex_plugin_scanner.checks.mcp_security import resolve_mcp_security_context, run_mcp_security_checks
from codex_plugin_scanner.integrations import cisco_mcp_inputs
from codex_plugin_scanner.integrations import cisco_mcp_scanner as cisco_mcp_module
from codex_plugin_scanner.integrations.cisco_skill_scanner import CiscoIntegrationStatus
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin
from tests.test_mcp_security import FakeCiscoFinding, _write_plugin, run_cisco_mcp_scan


@pytest.mark.parametrize("portable", [False, True])
def test_context_reports_unreadable_config(monkeypatch, tmp_path: Path, portable: bool) -> None:
    config = tmp_path / ("mcp.json" if portable else ".mcp.json")
    explicit = config if portable else None
    assert not resolve_mcp_security_context(tmp_path, config_path=explicit).target_present
    stat = Path.stat

    def denied(path: Path, **kwargs: Any):
        if path == config:
            raise PermissionError("private diagnostic")
        return stat(path, **kwargs)

    monkeypatch.setattr(Path, "stat", denied)
    context = resolve_mcp_security_context(tmp_path, config_path=explicit)
    assert context.target_present and context.summary and context.summary.skipped_inputs
    assert "private diagnostic" not in context.summary.message
    options = ScanOptions(cisco_mcp_scan="off")
    disabled = resolve_mcp_security_context(tmp_path, options, config_path=explicit)
    assert disabled.summary and not disabled.summary.skipped_inputs
    assert all(not check.applicable for check in run_mcp_security_checks(tmp_path, options, disabled))


@pytest.mark.parametrize("isolated", [True, False])
@pytest.mark.parametrize("scenario", ["denied", "missing", "optional", "denied-default"])
def test_config_preflight_preserves_input_gaps(monkeypatch, tmp_path: Path, isolated: bool, scenario: str) -> None:
    scan = cisco_mcp_module.run_cisco_mcp_scan if isolated else cisco_mcp_module._run_cisco_mcp_scan_in_process
    config = tmp_path / ".mcp.json"
    resolve = Path.resolve

    def checked(path: Path, strict: bool = False) -> Path:
        if path == config and scenario.startswith("denied"):
            raise PermissionError("private diagnostic")
        return resolve(path, strict=strict)

    monkeypatch.setattr(Path, "resolve", checked)
    summary = scan(tmp_path, mode="on", config_path=config if scenario in {"missing", "denied"} else None)
    assert summary.skipped_inputs == (scenario != "optional")
    assert "private diagnostic" not in summary.message
    assert ("No MCP configuration" in summary.message) == (scenario == "optional")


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
        monkeypatch.setattr(cisco_mcp_inputs, "_MAX_STATIC_TARGETS", 2)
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


def test_only_oversized_input_is_incomplete(monkeypatch, tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text("x" * 1_000_001, encoding="utf-8")
    monkeypatch.setattr(cisco_mcp_module, "_load_mcp_scanner_components", lambda **kwargs: {"DemoAnalyzer": object})
    summary = run_cisco_mcp_scan(tmp_path)
    restored = cisco_mcp_module._summary_from_payload(cisco_mcp_module._summary_payload(summary))
    assert restored.status == CiscoIntegrationStatus.SKIPPED
    assert restored.skipped_inputs
    monkeypatch.setattr("codex_plugin_scanner.checks.mcp_security.run_cisco_mcp_scan", lambda *args: restored)
    check = run_mcp_security_checks(tmp_path)[1]
    assert check.applicable and not check.completed and not check.passed


@pytest.mark.parametrize("failure", ["resolution", "analyzer", "empty", "malformed", "mixed"])
def test_input_or_analyzer_failure_keeps_findings_incomplete(monkeypatch, tmp_path, failure):
    _write_plugin(tmp_path)
    original_resolve = Path.resolve

    def resolve(path, *args, **kwargs):
        if failure == "resolution" and path.name == "server.py":
            raise PermissionError("fixture")
        return original_resolve(path, *args, **kwargs)

    class Analyzer:
        async def analyze(self, content, context):
            if failure == "analyzer":
                raise ValueError("fixture")
            if failure == "malformed":
                return {}
            if failure == "mixed":
                return [
                    None,
                    FakeCiscoFinding(severity="high", summary="private", analyzer="demo", threat_category="test"),
                ]
            return []

    monkeypatch.setattr(Path, "resolve", resolve)
    components = {} if failure == "empty" else {"DemoAnalyzer": Analyzer}
    monkeypatch.setattr(cisco_mcp_module, "_load_mcp_scanner_components", lambda **kwargs: components)
    summary = run_cisco_mcp_scan(tmp_path)
    assert summary.skipped_inputs == (failure == "resolution")
    assert bool(summary.analyzer_gaps) == (failure != "resolution")
    if failure == "mixed":
        assert summary.findings_by_severity["high"] > 0
        assert "private" not in repr(summary)
    monkeypatch.setattr("codex_plugin_scanner.checks.mcp_security.run_cisco_mcp_scan", lambda *args: summary)
    check = run_mcp_security_checks(tmp_path)[1]
    assert check.applicable and not check.completed and not check.passed
