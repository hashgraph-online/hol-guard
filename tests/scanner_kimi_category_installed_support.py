"""Installed current/prior Kimi category and full scanner report parity."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.checks import category_native, kimi
from codex_plugin_scanner.ecosystems.types import Ecosystem, NormalizedPackage
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.models import ScanOptions, ScanResult
from codex_plugin_scanner.scanner import scan_plugin


def _stable(result: ScanResult) -> ScanResult:
    trust = result.trust_report
    return replace(
        result,
        timestamp="",
        trust_report=replace(trust, computed_at="") if trust is not None else None,
        plugin_results=tuple(_stable(item) for item in result.plugin_results),
    )


def assert_installed_kimi(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, wheel: Path, selected_binary: Path
) -> None:
    installed = Path(codex_plugin_scanner.__file__).resolve().parent
    with ZipFile(wheel) as archive:
        for relative in (
            "checks/kimi.py",
            "checks/kimi_observations.py",
            "checks/kimi_rubric.py",
            "guard/contracts/data/scanner/kimi-category.v1.json",
        ):
            assert (installed / relative).read_bytes() == archive.read("codex_plugin_scanner/" + relative)
    status = native_runtime.native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    assert status.identity.path.resolve() == selected_binary
    assert ("native-scanner-kimi-category-v1" in status.capabilities.features) == (kind == "current")

    root = tmp_path / "kimi"
    root.mkdir()
    manifest = root / "kimi.plugin.json"
    raw = {
        "name": "synthetic",
        "version": "1.2.3",
        "skills": ["./private-missing"],
        "sessionStart": {"skill": 0},
        "mcpServers": {"private-demo": {"url": "http://example.invalid"}},
    }
    manifest.write_text(json.dumps(raw), encoding="utf-8")
    package = NormalizedPackage(Ecosystem.KIMI, "plugin", root, manifest_path=manifest, raw_manifest=raw)
    expected = (
        kimi.check_kimi_manifest(package),
        kimi.check_kimi_declared_paths(package),
        kimi.check_kimi_manifest_shapes(package),
        kimi.check_kimi_mcp_servers(package),
    )
    assert [len(check.findings) for check in expected] == [0, 1, 1, 1]
    options = ScanOptions(ecosystem="kimi", cisco_skill_scan="off", cisco_mcp_scan="off")
    with monkeypatch.context() as prior:
        prior.setattr(category_native, "runtime_answer", lambda *args, **kwargs: None)
        expected_scan = _stable(scan_plugin(root, options))
    assert expected_scan.ecosystems == ("kimi",)
    calls = []
    original = native_runtime._run_native_process

    def observe(path, args, **kwargs):
        if args == ("scanner-category-validation", "--stdin"):
            request = json.loads(kwargs["input_text"])
            if request["category"] == "kimi":
                assert Path(path).resolve() == selected_binary
                assert "private-" not in kwargs["input_text"] and str(root) not in kwargs["input_text"]
                assert "example.invalid" not in kwargs["input_text"]
                calls.append("kimi")
        return original(path, args, **kwargs)

    def no_legacy(*args, **kwargs):
        pytest.fail("The selected runtime silently used the previous Kimi projection")

    with monkeypatch.context() as patches:
        patches.setattr(native_runtime, "_run_native_process", observe)
        if kind == "current":
            patches.setattr(kimi, "materialize", no_legacy)
        assert kimi._category_checks(package) == expected
        assert _stable(scan_plugin(root, options)) == expected_scan
    assert calls == (["kimi", "kimi"] if kind == "current" else [])
