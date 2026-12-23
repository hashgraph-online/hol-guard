"""Tests for Guard consumer-mode Cisco integration."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.checks import mcp_security as mcp_security_module
from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard.cli import commands as guard_commands_module
from codex_plugin_scanner.guard.cli.render import emit_guard_payload
from codex_plugin_scanner.guard.native_runner_authority import NativeRunnerAuthorityError
from codex_plugin_scanner.guard.schemas.consumer_mode import build_consumer_mode_contract
from codex_plugin_scanner.integrations.cisco_mcp_scanner import CiscoMcpScanSummary
from codex_plugin_scanner.integrations.cisco_skill_scanner import CiscoIntegrationStatus
from codex_plugin_scanner.models import Finding, IntegrationResult, ScanOptions, ScanResult, Severity

FIXTURES = Path(__file__).parent / "fixtures"


def _write_mcp_plugin(plugin_dir: Path) -> None:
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


def _fake_cisco_summary(*_args: object, **_kwargs: object) -> CiscoMcpScanSummary:
    finding = Finding(
        rule_id="MCP_COMMAND_INJECTION",
        severity=Severity.HIGH,
        category="mcp-security",
        title="Detected command injection",
        description="Synthetic Cisco finding for consumer evidence rendering.",
        file_path=".mcp.json",
        source="cisco-mcp-scanner",
    )
    return CiscoMcpScanSummary(
        status=CiscoIntegrationStatus.ENABLED,
        message="Cisco MCP scanner completed static analysis for 2 target(s) using yara analyzer(s).",
        findings=(finding,),
        targets_scanned=2,
        analyzers_used=("yara",),
        total_findings=1,
        findings_by_severity={severity.value: int(severity is Severity.HIGH) for severity in Severity},
    )


def _build_scan_options(mode: str) -> ScanOptions:
    return ScanOptions(cisco_skill_scan=mode, cisco_mcp_scan=mode)


def test_build_consumer_mode_contract_includes_cisco_evidence_for_local_mcp_artifact(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    plugin_dir = tmp_path / "plugin"
    _write_mcp_plugin(plugin_dir)
    monkeypatch.setattr(mcp_security_module, "run_cisco_mcp_scan", _fake_cisco_summary)

    payload = build_consumer_mode_contract(plugin_dir, options=_build_scan_options("on"))

    cisco_evidence = payload["cisco_evidence"]

    assert cisco_evidence["mode"] == "offline-only"
    assert cisco_evidence["status"] == "enabled"
    assert cisco_evidence["finding_count"] == 1
    assert cisco_evidence["target_count"] == 2
    assert cisco_evidence["summary"] == "1 finding across 2 local MCP target(s)"
    assert cisco_evidence["integrations"][0]["name"] == "cisco-mcp-scanner"
    assert any(
        integration["name"] == "cisco-mcp-scanner" for integration in payload["trust_evidence_bundle"]["integrations"]
    )


def test_build_consumer_mode_contract_omits_cisco_evidence_without_local_mcp_artifact() -> None:
    payload = build_consumer_mode_contract(FIXTURES / "good-plugin", options=_build_scan_options("on"))

    assert "cisco_evidence" not in payload


def test_build_consumer_mode_contract_includes_rebased_cisco_mcp_integration(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()

    def fake_scan_plugin(path: Path, options: ScanOptions | None = None) -> ScanResult:
        return ScanResult(
            score=92,
            grade="A",
            categories=(),
            timestamp="2026-04-13T00:00:00+00:00",
            plugin_dir=str(path),
            findings=(),
            severity_counts={severity: 0 for severity in ("critical", "high", "medium", "low", "info")},
            integrations=(
                IntegrationResult(
                    name="workspace / cisco-mcp-scanner",
                    status="enabled",
                    message="Cisco MCP scanner completed static analysis for 2 target(s) with no findings.",
                    metadata={"scan_mode": "static", "targets_scanned": "2"},
                ),
            ),
            scope="repository",
            ecosystems=("codex",),
            packages=(),
        )

    monkeypatch.setattr("codex_plugin_scanner.guard.schemas.consumer_mode.scan_plugin", fake_scan_plugin)

    payload = build_consumer_mode_contract(target)

    assert payload["cisco_evidence"]["summary"] == "0 findings across 2 local MCP target(s)"
    assert payload["cisco_evidence"]["integrations"][0]["name"] == "workspace / cisco-mcp-scanner"


@pytest.mark.parametrize("command", ["scan", "preflight", "explain"])
def test_local_scan_context_is_visible_without_json(command: str, capsys: pytest.CaptureFixture[str]) -> None:
    payload = _complete_contract()
    payload["scanner_context"] = {
        "schema_version": "guard.local-scan-context.v1",
        "declared": ["tools:[red]forecast[/red]", "read", "write", "connect", "list", "hidden-sixth"],
        "profile": "local-install",
        "cisco_policy": "strict",
        "freshness": "stale",
        "expires_at": "2026-12-01T00:00:00Z",
    }
    emit_guard_payload(command, payload, as_json=False)
    output = capsys.readouterr().out
    assert "tools:[red]forecast[/red]" in output
    assert "1 more" in output and "hidden-sixth" not in output
    assert "strict" in output and "local-install" in output
    assert "stale" in output and "2026-12-01T00:00:00Z" in output


@pytest.mark.parametrize("command", ["scan", "preflight", "explain"])
def test_guard_render_surfaces_cisco_evidence_for_local_mcp_artifact(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    command: str,
) -> None:
    plugin_dir = tmp_path / "plugin"
    _write_mcp_plugin(plugin_dir)
    monkeypatch.setattr(mcp_security_module, "run_cisco_mcp_scan", _fake_cisco_summary)
    payload = build_consumer_mode_contract(plugin_dir, options=_build_scan_options("on"))

    emit_guard_payload(command, payload, as_json=False)
    output = capsys.readouterr().out

    assert "Cisco static scan evidence" in output
    assert "offline only" in output
    assert "1 finding across 2 local MCP target(s)" in output


@pytest.mark.parametrize(
    ("argv", "expected_harness"),
    [
        (["guard", "scan", "TARGET", "--cisco-mode", "off", "--json"], None),
        (["guard", "preflight", "TARGET", "--harness", "codex", "--cisco-mode", "on", "--json"], "codex"),
    ],
)
def test_guard_commands_thread_cisco_mode_to_consumer_scan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    expected_harness: str | None,
) -> None:
    captured: dict[str, object] = {}
    target = tmp_path / "target"
    target.mkdir()

    def fake_run_consumer_scan(
        path: Path,
        intended_harness: str | None = None,
        options: ScanOptions | None = None,
    ) -> dict[str, object]:
        captured["path"] = path
        captured["intended_harness"] = intended_harness
        captured["options"] = options
        return {"ok": True}

    monkeypatch.setattr(guard_commands_module, "run_consumer_scan", fake_run_consumer_scan)

    resolved_argv = [str(target) if value == "TARGET" else value for value in argv]
    rc = main(resolved_argv)
    json.loads(capsys.readouterr().out)

    options = captured["options"]

    assert rc == 0
    assert captured["path"] == target.resolve()
    assert captured["intended_harness"] == expected_harness
    assert isinstance(options, ScanOptions)
    assert options.cisco_skill_scan == resolved_argv[resolved_argv.index("--cisco-mode") + 1]
    assert options.cisco_mcp_scan == resolved_argv[resolved_argv.index("--cisco-mode") + 1]


def test_guard_explain_threads_cisco_mode_for_local_paths(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    captured: dict[str, object] = {}
    target = tmp_path / "target"
    target.mkdir()

    def fake_run_consumer_scan(
        path: Path,
        intended_harness: str | None = None,
        options: ScanOptions | None = None,
    ) -> dict[str, object]:
        captured["path"] = path
        captured["intended_harness"] = intended_harness
        captured["options"] = options
        return {
            "artifact_snapshot": {"path": str(path)},
            "capability_manifest": {"ecosystems": ["codex"]},
            "policy_recommendation": {"action": "allow"},
            "cisco_evidence": {
                "mode": "offline-only",
                "status": "skipped",
                "finding_count": 0,
                "target_count": 1,
                "summary": "Cisco MCP scanning disabled for 1 local MCP target(s)",
                "integrations": [
                    {
                        "name": "cisco-mcp-scanner",
                        "status": "skipped",
                        "message": "Cisco MCP scanning disabled by configuration.",
                        "findings_count": 0,
                        "metadata": {},
                    }
                ],
            },
        }

    monkeypatch.setattr(guard_commands_module, "run_consumer_scan", fake_run_consumer_scan)

    rc = main(["guard", "explain", str(target), "--cisco-mode", "off"])
    output = capsys.readouterr().out
    options = captured["options"]

    assert rc == 0
    assert captured["path"] == target.resolve()
    assert captured["intended_harness"] is None
    assert isinstance(options, ScanOptions)
    assert options.cisco_skill_scan == "off"
    assert options.cisco_mcp_scan == "off"
    assert "Cisco static scan evidence" in output
    assert "Cisco MCP scanning disabled for 1 local MCP target(s)" in output


def _fake_scan_result(path: Path, options: ScanOptions | None = None) -> ScanResult:
    return ScanResult(
        score=71,
        declared_capabilities=("tools:forecast",),
        grade="C",
        categories=(),
        timestamp="2026-04-13T00:00:00+00:00",
        plugin_dir=str(path),
        findings=(
            Finding(
                rule_id="DEMO",
                severity=Severity.MEDIUM,
                category="demo",
                title="Loose permissions",
                description="Synthetic finding.",
            ),
        ),
        severity_counts={"medium": 1},
        scope="plugin",
        ecosystems=("codex",),
        packages=(),
    )


def _complete_contract() -> dict[str, object]:
    keys = (
        "threat_intelligence",
        "schema_version",
        "generated_at",
        "install_target",
        "artifact_snapshot",
        "capability_manifest",
        "artifact_diff",
        "provenance_record",
        "trust_evidence_bundle",
        "policy_recommendation",
        "abom_entry",
    )
    return {**{key: {} for key in keys}, "schema_version": "guard-consumer.v2", "install_verdict": {"action": "allow"}}


@pytest.mark.parametrize(
    "contract",
    [
        {},
        {key: value for key, value in _complete_contract().items() if key != "install_verdict"},
        {**_complete_contract(), "install_verdict": {}},
        {**_complete_contract(), "install_verdict": "allow"},
    ],
)
def test_build_consumer_mode_contract_refuses_an_incomplete_native_contract(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    contract: dict[str, object],
) -> None:
    def answer(_kind: str, _args: dict[str, object]) -> dict[str, object]:
        return {"contract": contract}

    module = "codex_plugin_scanner.guard.schemas.consumer_mode"
    monkeypatch.setattr(f"{module}.scan_plugin", _fake_scan_result)
    monkeypatch.setattr(f"{module}.native_runner_authority", answer)

    with pytest.raises(RuntimeError, match="install-time scan contract"):
        _ = build_consumer_mode_contract(tmp_path)


def test_build_consumer_mode_contract_ships_the_scan_to_the_native_kind(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    calls: list[tuple[str, dict[str, object]]] = []

    def fake_authority(kind: str, args: dict[str, object]) -> dict[str, object]:
        calls.append((kind, args))
        return {
            "contract": {
                "cisco_evidence": {},
                "scanner_context": {"declared": ["tools:forecast"]},
                **_complete_contract(),
            }
        }

    module = "codex_plugin_scanner.guard.schemas.consumer_mode"
    monkeypatch.setattr(f"{module}.scan_plugin", _fake_scan_result)
    monkeypatch.setattr(f"{module}.native_runner_authority", fake_authority)

    payload = build_consumer_mode_contract(tmp_path, intended_harness="codex")

    assert list(payload)[:2] == ["schema_version", "generated_at"]
    assert list(payload)[-1] == "cisco_evidence"
    assert payload["scanner_context"] == {"declared": ["tools:forecast"]}
    assert calls == [
        (
            "consumer_mode_contract",
            {
                "target": str(tmp_path),
                "target_name": tmp_path.name,
                "intended_harness": "codex",
                "scan": {
                    "score": 71,
                    "declared_capabilities": ["tools:forecast"],
                    "cisco_policy": "balanced",
                    "grade": "C",
                    "timestamp": "2026-04-13T00:00:00+00:00",
                    "plugin_dir": str(tmp_path),
                    "scope": "plugin",
                    "ecosystems": ["codex"],
                    "packages": [],
                    "category_names": [],
                    "findings": [{"title": "Loose permissions", "severity": "medium"}],
                    "severity_counts": {"medium": 1},
                    "integrations": [],
                    "trust_total": None,
                },
            },
        )
    ]


def test_build_consumer_mode_contract_fails_closed_without_the_native_runtime(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    def unavailable(_kind: str, _args: dict[str, object]) -> dict[str, object]:
        raise NativeRunnerAuthorityError("native_runner_authority_unavailable")

    module = "codex_plugin_scanner.guard.schemas.consumer_mode"
    monkeypatch.setattr(f"{module}.scan_plugin", _fake_scan_result)
    monkeypatch.setattr(f"{module}.native_runner_authority", unavailable)

    with pytest.raises(RuntimeError, match="install-time scan contract"):
        _ = build_consumer_mode_contract(tmp_path)
