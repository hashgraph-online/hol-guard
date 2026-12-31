"""Exercise the best-practices category through current and prior installed routes."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.checks import best_practices, category_native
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


def assert_installed_best_practices(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, wheel: Path, selected_binary: Path
) -> None:
    installed = Path(codex_plugin_scanner.__file__).resolve().parent
    with ZipFile(wheel) as archive:
        for relative in (
            "checks/best_practices.py",
            "checks/best_practice_observations.py",
            "checks/best_practice_rubric.py",
            "guard/contracts/data/scanner/best-practices.v1.json",
        ):
            assert (installed / relative).read_bytes() == archive.read("codex_plugin_scanner/" + relative)
    status = native_runtime.native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    assert status.identity.path.resolve() == selected_binary
    assert ("native-scanner-best-practices-category-v1" in status.capabilities.features) == (kind == "current")

    root = tmp_path / "best-practices"
    manifest = root / ".codex-plugin/plugin.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text('{"name":"synthetic","version":"1.0.0","skills":"./skills"}', encoding="utf-8")
    skill = root / "skills/private-skill/SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("private body without frontmatter", encoding="utf-8")
    (root / ".env").write_text("SYNTHETIC_FIXTURE=private-value\n", encoding="utf-8")
    expected = (
        best_practices.check_readme(root),
        best_practices.check_skills_directory(root),
        best_practices.check_skill_frontmatter(root),
        best_practices.check_no_env_files(root),
        best_practices.check_codexignore(root),
    )
    assert [len(check.findings) for check in expected] == [1, 0, 1, 1, 1]
    options = ScanOptions(ecosystem="codex", cisco_skill_scan="off", cisco_mcp_scan="off")
    with monkeypatch.context() as prior:
        prior.setattr(category_native, "runtime_answer", lambda *args, **kwargs: None)
        expected_scan = _stable(scan_plugin(root, options))
    assert expected_scan.ecosystems == ("codex",)
    calls = []
    original = native_runtime._run_native_process

    def observe(path, args, **kwargs):
        if args == ("scanner-category-validation", "--stdin"):
            wire = kwargs["input_text"]
            request = json.loads(wire)
            if request["category"] == "best-practices":
                assert Path(path).resolve() == selected_binary
                for private in ("private-skill", "private-value", str(tmp_path), "README.md", ".env"):
                    assert private not in wire
                calls.append("best-practices")
        return original(path, args, **kwargs)

    def no_legacy(*args, **kwargs):
        pytest.fail("Selected best-practices runtime used the compatibility projection")

    with monkeypatch.context() as current:
        current.setattr(native_runtime, "_run_native_process", observe)
        if kind == "current":
            current.setattr(best_practices, "materialize", no_legacy)
        assert best_practices.run_best_practice_checks(root) == expected
        assert _stable(scan_plugin(root, options)) == expected_scan
    assert calls == (["best-practices", "best-practices"] if kind == "current" else [])
