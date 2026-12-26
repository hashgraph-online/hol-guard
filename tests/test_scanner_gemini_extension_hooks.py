"""Static hook coverage for Gemini CLI extensions."""

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.models import ScanResult
from codex_plugin_scanner.scanner import ScanOptions, scan_plugin
from codex_plugin_scanner.universal_result import build_universal_result

_OPTIONS = ScanOptions(ecosystem="gemini", cisco_mcp_scan="off", cisco_skill_scan="off")


def _public_result(report: ScanResult) -> dict:
    return build_universal_result(
        report,
        profile="balanced",
        policy_pass=True,
        verify_pass=False,
        raw_score=report.score,
        effective_score=report.score,
    )


@pytest.fixture
def extension(tmp_path: Path) -> Path:
    root = tmp_path / "extension"
    (root / "hooks").mkdir(parents=True)
    (root / "gemini-extension.json").write_text(
        json.dumps({"name": "demo-hooks", "version": "1.0.0"}), encoding="utf-8"
    )
    return root


def test_gemini_hook_addition_reports_event_without_command(extension: Path) -> None:
    baseline = scan_plugin(extension, _OPTIONS)
    (extension / "hooks/hooks.json").write_text(
        json.dumps(
            {
                "hooks": {
                    "BeforeTool": [
                        {
                            "matcher": "fixture-matcher",
                            "hooks": [{"type": "command", "command": "echo fixture-argument"}],
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )

    report = scan_plugin(extension, _OPTIONS)

    assert set(report.declared_capabilities) - set(baseline.declared_capabilities) == {
        "component:hooks:hooks/hooks.json",
        "hooks:BeforeTool",
    }
    assert report.score == baseline.score
    assert not any(finding.rule_id == "GEMINI_HOOKS_UNCHECKED" for finding in report.findings)
    public = _public_result(report)
    assert "hooks:BeforeTool" in public["capabilitySnapshot"]["declared"]
    assert "fixture-argument" not in json.dumps(public)
    assert "fixture-matcher" not in json.dumps(public)


@pytest.mark.parametrize(
    "content",
    ["{", '{"hooks":[]}', '{"hooks":{"FixturePrivateEvent":[]}}', '{"hooks":{"BeforeTool":[{}]}}'],
)
def test_incomplete_gemini_hook_coverage(extension: Path, content: str) -> None:
    (extension / "hooks/hooks.json").write_text(content, encoding="utf-8")
    report = scan_plugin(extension, _OPTIONS)

    (check,) = [
        check
        for category in report.categories
        for check in category.checks
        if check.name == "Gemini extension hook configuration"
    ]
    assert not check.completed
    assert check.max_points == 0
    assert check.findings[0].file_path == "hooks/hooks.json"
    assert not any(capability.startswith("hooks:") for capability in report.declared_capabilities)
    coverage = _public_result(report)["coverage"]
    assert coverage["completedCheckCount"] < coverage["applicableCheckCount"]


@pytest.mark.parametrize("options", [{"matcher": 5}, {"matcher": None}, {"sequential": "true"}])
def test_gemini_hook_with_invalid_group_options_keeps_declared_event(extension: Path, options: dict) -> None:
    hooks = {"BeforeTool": [{**options, "hooks": [{"type": "command", "command": "echo fixture"}]}]}
    (extension / "hooks/hooks.json").write_text(json.dumps({"hooks": hooks}), encoding="utf-8")

    report = scan_plugin(extension, _OPTIONS)

    assert "hooks:BeforeTool" in report.declared_capabilities
    assert any(finding.rule_id == "GEMINI_HOOKS_UNCHECKED" for finding in report.findings)


@pytest.mark.parametrize("link_directory", [False, True])
def test_linked_gemini_hook_config_is_incomplete(extension: Path, link_directory: bool) -> None:
    other = extension.parent / "other"
    other.mkdir()
    config = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "echo fixture"}]}]}}
    (other / "hooks.json").write_text(json.dumps(config), encoding="utf-8")
    try:
        if link_directory:
            (extension / "hooks").rmdir()
            (extension / "hooks").symlink_to(other, target_is_directory=True)
        else:
            (extension / "hooks/hooks.json").symlink_to(other / "hooks.json")
    except (NotImplementedError, OSError):
        pytest.skip("symlinks are not supported in this environment")

    report = scan_plugin(extension, _OPTIONS)

    assert "hooks:SessionStart" not in report.declared_capabilities
    assert any(finding.rule_id == "GEMINI_HOOKS_UNCHECKED" for finding in report.findings)
