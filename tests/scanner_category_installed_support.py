"""Actual selected installed scanner category routes, with only synthetic local fixtures."""

from __future__ import annotations

import json
import os
import time
from dataclasses import replace
from pathlib import Path
from zipfile import ZipFile

import codex_plugin_scanner
import pytest
from codex_plugin_scanner import scanner
from codex_plugin_scanner.checks import category_native, claude, code_quality, gemini, opencode
from codex_plugin_scanner.checks import marketplace as codex_marketplace_checks
from codex_plugin_scanner.ecosystems.types import Ecosystem, NormalizedPackage
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.models import ScanOptions, ScanResult
from codex_plugin_scanner.scanner import scan_plugin
from tests import scanner_claude_historical as historical_claude
from tests import scanner_gemini_historical as historical_gemini
from tests import scanner_marketplace_historical as historical_marketplace
from tests.scanner_claude_category_fixtures import cases, legacy, oracle_vectors
from tests.scanner_kimi_category_installed_support import assert_installed_kimi


def _fixture(root: Path, category: str) -> NormalizedPackage:
    root.mkdir()
    if category == "claude":
        manifest = root / "plugin.json"
        manifest.write_text("{}", encoding="utf-8")
        (root / "private-skill.md").write_text("private-body", encoding="utf-8")
        return NormalizedPackage(
            Ecosystem.CLAUDE,
            "single-plugin",
            root,
            manifest_path=manifest,
            raw_manifest={"name": "", "version": False, "path": "private-path"},
            components={"skills": ("private-skill.md",)},
        )
    if category == "gemini":
        (root / "private-command.toml").write_text("prompt = [private-body", encoding="utf-8")
        return NormalizedPackage(
            Ecosystem.GEMINI,
            "extension",
            root,
            raw_manifest={
                "name": "private-name",
                "version": "private-version",
                "contextFileName": "private-context",
                "mcpServers": {"example": {"url": "https://private-user:private-password@example.invalid"}},
            },
            components={"commands": ("private-command.toml",)},
            metadata={"hooks_incomplete": "true"},
        )
    raise ValueError("Unknown scanner category fixture.")


def _stable(result: ScanResult) -> ScanResult:
    trust = result.trust_report
    return replace(
        result,
        timestamp="",
        trust_report=replace(trust, computed_at="") if trust is not None else None,
        plugin_results=tuple(_stable(item) for item in result.plugin_results),
    )


def _multi_category(root: Path) -> None:
    (root / ".claude-plugin").mkdir(parents=True)
    (root / ".claude-plugin/plugin.json").write_text('{"name":"synthetic-claude"}', encoding="utf-8")
    (root / "gemini-extension.json").write_text('{"name":"synthetic-gemini","version":"1.2.3"}', encoding="utf-8")


def assert_installed_categories(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, wheel: Path, selected_binary: Path
) -> None:
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    with ZipFile(wheel) as archive:
        for relative in (
            "checks/category_native.py",
            "checks/category_page.py",
            "checks/claude_chunked.py",
            "checks/claude_package_chunked.py",
            "checks/gemini_chunked.py",
            "checks/marketplace_chunked.py",
            "checks/claude.py",
            "checks/claude_native.py",
            "checks/claude_observations.py",
            "checks/code_quality.py",
            "checks/code_quality_native.py",
            "checks/gemini.py",
            "checks/gemini_category_facts.py",
            "checks/marketplace.py",
            "checks/marketplace_native.py",
            "checks/opencode.py",
            "checks/opencode_observations.py",
            "checks/opencode_rubric.py",
            "guard/contracts/data/scanner/opencode-category.v1.json",
            "checks/security.py",
            "checks/security_mcp_transport.py",
        ):
            assert (package / relative).read_bytes() == archive.read("codex_plugin_scanner/" + relative)
    status = native_runtime.native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    assert status.identity.path.resolve() == selected_binary
    categories = ("claude", "gemini")
    for category in (*categories, "marketplace", "code-quality", "opencode"):
        assert (f"native-scanner-{category}-category-v1" in status.capabilities.features) == (kind == "current")

    helper = native_runtime.native_bundled_helper_status(deadline_monotonic=time.monotonic() + 20)
    assert helper.identity and helper.manifest and helper.capabilities
    assert "native-scanner-category-page-v2" in helper.capabilities.features
    assert ("native-scanner-category-page-v2" in status.capabilities.features) == (kind == "current")
    category_binary = selected_binary if kind == "current" else helper.identity.path.resolve()
    for module, old in (
        (claude, "_legacy_run_claude_checks"),
        (claude, "_legacy_run_shared_claude_checks"),
        (gemini, "_legacy_gemini_checks"),
        (codex_marketplace_checks, "_legacy_run_marketplace_checks"),
    ):
        assert not hasattr(module, old)
    fixtures = [_fixture(tmp_path / category, category) for category in categories]
    expected = (
        historical_claude._legacy_run_claude_checks(fixtures[0]),
        historical_gemini._legacy_gemini_checks(fixtures[1]),
    )
    oracle_root = tmp_path / "claude-marketplace"
    oracle_name = "scanner_category_claude_parity.json"
    if os.name == "nt":
        oracle_name = "scanner_category_claude_windows_parity.json"
    oracle_path = Path(__file__).parents[1] / "rust/crates/guard-runtime/testdata" / oracle_name
    assert json.loads(json.dumps(oracle_vectors(oracle_root))) == json.loads(oracle_path.read_text(encoding="utf-8"))
    oracle_cases = cases(oracle_root)
    marketplace_packages, marketplace_include, marketplace_shared = oracle_cases[4]
    shared_packages, shared_include, shared = oracle_cases[7]
    assert not marketplace_shared and shared
    expected_marketplace = legacy(marketplace_packages, marketplace_include, marketplace_shared)
    expected_shared = legacy(shared_packages, shared_include, shared)
    codex_marketplace = tmp_path / "codex-marketplace"
    codex_marketplace.mkdir()
    (codex_marketplace / "marketplace.json").write_text(
        json.dumps(
            {
                "name": "private-name",
                "plugins": [
                    {
                        "source": {"source": "local", "path": "../private-path"},
                        "policy": {},
                        "category": False,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    expected_codex_marketplace = historical_marketplace._legacy_run_marketplace_checks(codex_marketplace)
    absent_marketplace = tmp_path / "empty-marketplace"
    absent_marketplace.mkdir()
    expected_absent_marketplace = historical_marketplace._legacy_run_marketplace_checks(absent_marketplace)
    quality = tmp_path / "quality"
    quality.mkdir()
    (quality / "PRIVATE_quality.ts").write_text(
        "eval(value); new Function('return value'); exec(`command ${value}`);", encoding="utf-8"
    )
    expected_quality = code_quality.check_no_eval(quality), code_quality.check_no_shell_injection(quality)
    assert [len(check.findings) for check in expected_quality] == [2, 1]
    multi = tmp_path / "multi"
    _multi_category(multi)
    (multi / "PRIVATE_quality.ts").write_text("eval(value);", encoding="utf-8")
    scan_options = ScanOptions(ecosystem="auto", cisco_skill_scan="off", cisco_mcp_scan="off")
    with monkeypatch.context() as prior:
        prior.setattr(category_native, "runtime_answer", lambda *args, **kwargs: None)
        prior.setattr(scanner, "run_claude_checks", historical_claude._legacy_run_claude_checks)
        prior.setattr(scanner, "run_shared_claude_checks", historical_claude._legacy_run_shared_claude_checks)
        prior.setattr(scanner, "run_gemini_checks", historical_gemini._legacy_gemini_checks)
        prior.setattr(scanner, "run_marketplace_checks", historical_marketplace._legacy_run_marketplace_checks)
        expected_scan = _stable(scan_plugin(multi, scan_options))
    assert set(categories) <= set(expected_scan.ecosystems)
    calls: list[str] = []
    original = native_runtime._run_native_process

    def observe(path, args, **kwargs):
        if args in (("scanner-category-validation", "--stdin"), ("scanner-category-validation-page", "--stdin")):
            expected_runtime = category_binary if args[0].endswith("-page") else selected_binary
            assert Path(path).resolve() == expected_runtime
            wire = kwargs["input_text"]
            assert isinstance(wire, str)
            for private in ("private-", "PRIVATE_", "example.invalid", str(tmp_path)):
                assert private not in wire
            request = json.loads(wire)
            calls.append(request["category"])
        return original(path, args, **kwargs)

    def no_legacy(*args, **kwargs):
        pytest.fail("The selected current scanner category silently used the old projection")

    with monkeypatch.context() as patches:
        patches.setattr(native_runtime, "_run_native_process", observe)
        if kind == "current":
            for name in ("check_no_eval", "check_no_shell_injection", "_project_eval", "_project_shell"):
                patches.setattr(code_quality, name, no_legacy)
        result = (
            claude.run_claude_checks(fixtures[0]),
            gemini.run_gemini_checks(fixtures[1]),
        )
        actual_codex_marketplace = codex_marketplace_checks.run_marketplace_checks(codex_marketplace)
        before_absent = list(calls)
        assert codex_marketplace_checks.run_marketplace_checks(absent_marketplace) == expected_absent_marketplace
        assert calls == [*before_absent, "marketplace"]
        actual_quality = code_quality.run_code_quality_checks(quality)
        before_scan = len(calls)
        actual_scan = _stable(scan_plugin(multi, scan_options))
        scan_calls = calls[before_scan:]
        after_scan = len(calls)
        marketplace = claude.run_claude_checks(marketplace_packages[0], include_components=marketplace_include)
        shared_marketplace = claude.run_shared_claude_checks(shared_packages)
    assert actual_quality == expected_quality
    assert actual_codex_marketplace == expected_codex_marketplace
    assert marketplace == expected_marketplace
    assert shared_marketplace == expected_shared
    assert actual_scan == expected_scan
    assert result == expected
    legacy_calls = {"code-quality", "operational-security", "best-practices"}
    assert [name for name in calls[:before_scan] if name not in legacy_calls] == [
        *categories,
        "marketplace",
        "marketplace",
    ]
    assert set(categories) <= set(scan_calls)
    assert [name for name in calls[after_scan:] if name not in legacy_calls] == ["claude", "claude"]
    if kind == "current":
        assert calls.count("code-quality") == 3
    else:
        assert not legacy_calls.intersection(calls)
    assert Path(category_native.__file__).resolve().is_relative_to(package)

    assert_installed_kimi(kind, tmp_path, monkeypatch, wheel, selected_binary)
    _assert_opencode(kind, tmp_path, monkeypatch, selected_binary)


def _assert_opencode(kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, selected_binary: Path) -> None:
    root = tmp_path / "opencode"
    command = root / ".opencode/commands/private-command.md"
    command.parent.mkdir(parents=True)
    command.write_text("private non-frontmatter fixture", encoding="utf-8")
    manifest = root / "opencode.json"
    raw = {"plugin": ["./private-missing"], "mcp": []}
    manifest.write_text(json.dumps(raw), encoding="utf-8")
    package = NormalizedPackage(
        Ecosystem.OPENCODE,
        "workspace",
        root,
        manifest_path=manifest,
        raw_manifest=raw,
        components={"commands": (".opencode/commands/private-command.md",)},
    )
    expected = (
        opencode.check_opencode_config(package),
        opencode.check_opencode_plugins(package),
        opencode.check_opencode_commands(package),
        opencode.check_opencode_mcp_shape(package),
    )
    assert [len(check.findings) for check in expected] == [0, 1, 1, 1]
    options = ScanOptions(ecosystem="opencode", cisco_skill_scan="off", cisco_mcp_scan="off")
    with monkeypatch.context() as prior:
        prior.setattr(category_native, "runtime_answer", lambda *args, **kwargs: None)
        expected_scan = _stable(scan_plugin(root, options))
    assert expected_scan.ecosystems == ("opencode",)
    calls = []
    original = native_runtime._run_native_process

    def observe(path, args, **kwargs):
        if args == ("scanner-category-validation", "--stdin"):
            wire = kwargs["input_text"]
            request = json.loads(wire)
            if request["category"] == "opencode":
                assert Path(path).resolve() == selected_binary
                assert "private-" not in wire and str(tmp_path) not in wire and "opencode.json" not in wire
                calls.append(request["category"])
        return original(path, args, **kwargs)

    def no_legacy(*args, **kwargs):
        pytest.fail("Selected OpenCode runtime used the legacy projection")

    with monkeypatch.context() as current:
        current.setattr(native_runtime, "_run_native_process", observe)
        if kind == "current":
            current.setattr(opencode, "materialize", no_legacy)
        assert opencode.run_opencode_checks(package) == expected
        assert _stable(scan_plugin(root, options)) == expected_scan
    assert calls == (["opencode", "opencode"] if kind == "current" else [])
