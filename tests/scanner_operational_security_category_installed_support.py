"""Current and prior installed operational-security category verification."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.checks import category_native, operational_security
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.models import ScanOptions, ScanResult
from codex_plugin_scanner.scanner import scan_plugin


def _stable(result: ScanResult) -> ScanResult:
    trust = result.trust_report
    return replace(
        result,
        timestamp="",
        trust_report=replace(trust, computed_at="") if trust is not None else None,
        plugin_results=tuple(_stable(row) for row in result.plugin_results),
    )


def assert_installed_operational(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, wheel: Path, selected_binary: Path
) -> None:
    installed = Path(codex_plugin_scanner.__file__).resolve().parent
    with ZipFile(wheel) as archive:
        for relative in (
            "checks/operational_security.py",
            "checks/operational_security_observations.py",
            "checks/operational_security_rubric.py",
            "guard/contracts/data/scanner/operational-security.v1.json",
        ):
            assert (installed / relative).read_bytes() == archive.read("codex_plugin_scanner/" + relative)
    status = native_runtime.native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    assert status.identity.path.resolve() == selected_binary
    assert ("native-scanner-operational-security-category-v1" in status.capabilities.features) == (kind == "current")

    root = tmp_path / "operational"
    manifest = root / ".codex-plugin/plugin.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text('{"name":"synthetic","version":"1.0.0"}', encoding="utf-8")
    workflow = root / ".github/workflows/private-workflow.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        "permissions: write-all\nsteps:\n - uses: example/private-action@v1\n",
        encoding="utf-8",
    )
    (root / "package.json").write_text('{"scripts":{"preinstall":"echo synthetic-private"}}', encoding="utf-8")
    options = ScanOptions(ecosystem="codex", cisco_skill_scan="off", cisco_mcp_scan="off")
    with monkeypatch.context() as prior:
        prior.setattr(category_native, "runtime_answer", lambda *args, **kwargs: None)
        expected = operational_security.run_operational_security_checks(root)
        expected_scan = _stable(scan_plugin(root, options))
    assert expected[0].findings[0].line_number == 3
    assert expected[1].findings[0].line_number == 1
    assert expected[5].passed and expected[5].findings
    assert expected_scan.ecosystems == ("codex",)
    calls = []
    original = native_runtime._run_native_process

    def observe(path, args, **kwargs):
        if args == ("scanner-category-validation", "--stdin"):
            wire = kwargs["input_text"]
            request = json.loads(wire)
            if request["category"] == "operational-security":
                assert Path(path).resolve() == selected_binary
                for private in (
                    "private-workflow",
                    "private-action",
                    "synthetic-private",
                    str(tmp_path),
                    "package.json",
                ):
                    assert private not in wire
                calls.append("operational-security")
        return original(path, args, **kwargs)

    def no_legacy(*args, **kwargs):
        pytest.fail("Selected operational runtime used the original result projection")

    with monkeypatch.context() as current:
        current.setattr(native_runtime, "_run_native_process", observe)
        if kind == "current":
            current.setattr(operational_security, "materialize", no_legacy)
        assert operational_security.run_operational_security_checks(root) == expected
        assert _stable(scan_plugin(root, options)) == expected_scan
    assert calls == (["operational-security", "operational-security"] if kind == "current" else [])
