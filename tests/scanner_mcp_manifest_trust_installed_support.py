"""Validate the complete installed MCP manifest trust rubric on current and prior runtimes."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner import trust_mcp_scoring as scoring
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.models import ScanOptions, ScanResult
from codex_plugin_scanner.scanner import scan_plugin


def _stable(result: ScanResult) -> ScanResult:
    trust = result.trust_report
    return replace(result, timestamp="", trust_report=replace(trust, computed_at="") if trust else None)


def assert_installed_mcp_manifest_trust(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, wheel: Path, selected_binary: Path
) -> None:
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    with ZipFile(wheel) as archive:
        for relative in (
            "trust_mcp_scoring.py",
            "trust_rubric_transport.py",
            "guard/contracts/data/trust/mcp-manifest-rubric.v1.json",
            "guard/contracts/data/trust/mcp-baseline.v1.json",
        ):
            assert (package / relative).read_bytes() == archive.read("codex_plugin_scanner/" + relative)
    status = native_runtime.native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    assert status.identity.path.resolve() == selected_binary
    assert (scoring._MANIFEST_PROTOCOL.feature in status.capabilities.features) == (kind == "current")

    folder = tmp_path / ".codex-plugin"
    folder.mkdir()
    (folder / "plugin.json").write_text(
        json.dumps({"name": "sample-catalog", "version": "1.2.3", "description": "Synthetic catalog."}),
        encoding="utf-8",
    )
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"sample-server": {"command": "synthetic-command", "args": ["fixture"]}}}),
        encoding="utf-8",
    )
    options = ScanOptions(ecosystem="codex", cisco_skill_scan="off", cisco_mcp_scan="off")
    with monkeypatch.context() as prior:
        prior.setattr(scoring, "runtime_answer", lambda *args, **kwargs: None)
        expected = _stable(scan_plugin(tmp_path, options))
    assert expected.trust_report is not None
    domain = next(item for item in expected.trust_report.domains if item.domain == "mcp")
    assert len(domain.adapters) == 6

    calls = 0
    original = native_runtime._run_native_process

    def observe(path, args, **kwargs):
        nonlocal calls
        if args == ("scanner-mcp-manifest-trust", "--stdin"):
            assert Path(path).resolve() == selected_binary
            wire = kwargs["input_text"]
            assert "synthetic-command" not in wire and "fixture" not in wire and str(tmp_path) not in wire
            facts = json.loads(wire)["facts"]
            assert set(facts) == {"parse_valid", "execution_score", "transport_score", "named", "endpoint", "shape"}
            calls += 1
        return original(path, args, **kwargs)

    with monkeypatch.context() as selected:
        selected.setattr(native_runtime, "_run_native_process", observe)
        assert _stable(scan_plugin(tmp_path, options)) == expected
    assert calls == (1 if kind == "current" else 0)
