"""Require matching manifest check rows through the isolated installed scanner."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from codex_plugin_scanner import guard_coverage_bridge as coverage
from codex_plugin_scanner import trust_mcp_scoring as mcp_trust
from codex_plugin_scanner import trust_plugin_scoring as plugin_trust
from codex_plugin_scanner import trust_skill_rubric as skill_trust
from codex_plugin_scanner.checks import manifest, manifest_native
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from codex_plugin_scanner.models import ScanOptions, ScanResult
from codex_plugin_scanner.scanner import scan_plugin


def _stable(result: ScanResult) -> ScanResult:
    trust = result.trust_report
    return replace(result, timestamp="", trust_report=replace(trust, computed_at="") if trust else None)


def _check_coverage_report() -> None:
    """Require real standalone v2 output on the packaged current runtime."""
    assert runtime_offers("native-scanner-guard-coverage-report-v2")

    def compare(result: SimpleNamespace) -> None:
        with patch.object(coverage, "_project_coverage", coverage._legacy_projection):
            bridge = coverage._build_guard_coverage_bridge_compat(result)
        expected = (
            None
            if bridge is None
            else (
                bridge,
                coverage.guard_coverage_markdown_lines(bridge),
                coverage.guard_coverage_text_lines(bridge),
            )
        )
        with patch.object(
            coverage,
            "_build_guard_coverage_bridge_compat",
            side_effect=AssertionError("legacy coverage report used"),
        ):
            assert coverage.build_guard_coverage_presentation(result) == expected

    compare(
        SimpleNamespace(
            ecosystems=("codex", "claude", "mcp"),
            packages=(
                SimpleNamespace(ecosystem="claude", components=("mcp_files",)),
                SimpleNamespace(ecosystem="codex", components=("skills", "hooks")),
                SimpleNamespace(ecosystem="mcp", components=("mcp_servers",)),
            ),
        )
    )
    # Every surface mask, all five mapped harnesses in non-native order,
    # with and without the portable boundary. Batching the harnesses keeps
    # this proof to 30 real native reports plus 15 standalone reports.
    hosts = ("codex", "claude", "gemini", "opencode", "kimi")
    components = ("mcp_files", "skills", "clients", "hooks")
    portable = SimpleNamespace(ecosystem="mcp", components=("mcp_files",))
    for mask in range(1, 1 << len(components)):
        selected = tuple(component for bit, component in enumerate(components) if mask & (1 << bit))
        packages = tuple(SimpleNamespace(ecosystem=host, components=selected) for host in hosts)
        compare(SimpleNamespace(ecosystems=hosts, packages=packages))
        compare(SimpleNamespace(ecosystems=(*hosts, "mcp"), packages=(*packages, portable)))
        compare(
            SimpleNamespace(
                ecosystems=("agent-plugins",),
                packages=(SimpleNamespace(ecosystem="agent-plugins", components=selected),),
            )
        )
    # Preserve a bound null answer rather than inventing an unavailable report.
    compare(
        SimpleNamespace(ecosystems=("gemini",), packages=(SimpleNamespace(ecosystem="gemini", components=("skills",)),))
    )


def main() -> None:
    assert sys.flags.isolated and sys.prefix != sys.base_prefix
    assert "HOL_GUARD_NATIVE_BINARY" not in os.environ
    assert Path(manifest_native.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
    assert runtime_offers("native-scanner-manifest-validation-v1")
    _check_coverage_report()
    assert runtime_offers(plugin_trust._FEATURE)
    assert runtime_offers(skill_trust._FEATURE)
    assert runtime_offers(mcp_trust._MANIFEST_PROTOCOL.feature)
    assert Path(mcp_trust.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
    assert Path(skill_trust.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
    assert Path(plugin_trust.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
    options = ScanOptions(ecosystem="codex", cisco_skill_scan="off", cisco_mcp_scan="off")
    observed = manifest_native.native_manifest_checks
    with tempfile.TemporaryDirectory(prefix="installed-scanner-manifest-") as directory:
        root = Path(directory)
        (root / ".codex-plugin").mkdir()
        (root / ".codex-plugin/plugin.json").write_text(
            json.dumps(
                {
                    "name": "sample-weather-catalog",
                    "version": "\u0661.\u0662.\u0663",
                    "description": "Public catalog fixture",
                    "skills": "./skills",
                    "interface": {"displayName": "Catalog", "screenshots": ["missing.svg", None]},
                },
            ),
            encoding="utf-8",
        )
        skill = root / "skills" / "sample"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text(
            "---\nname: sample\ndescription: Synthetic fixture metadata with a bounded description.\n"
            "tags: notes, sample, catalog\nlanguages: english\nrepo: https://example.invalid/sample\n"
            "commit: synthetic\n---\nSynthetic body.\n",
            encoding="utf-8",
        )
        (root / ".mcp.json").write_text(
            json.dumps({"mcpServers": {"synthetic": {"command": "synthetic-command", "args": ["fixture"]}}}),
            encoding="utf-8",
        )
        # A prior runtime returns before dispatch. The current installed
        # runtime must score the same bounded observations and use its feature.
        observed_trust = plugin_trust.runtime_answer
        trust_dispatches = []
        observed_skill = skill_trust.runtime_answer
        skill_dispatches = []
        observed_mcp = mcp_trust.runtime_answer
        mcp_dispatches = []

        def observe_trust(feature, command, request, **kwargs):
            assert feature == plugin_trust._FEATURE and command == plugin_trust._COMMAND
            original_dispatch = kwargs["on_dispatch"]

            def mark_dispatched():
                trust_dispatches.append(feature)
                original_dispatch()

            kwargs["on_dispatch"] = mark_dispatched
            return observed_trust(feature, command, request, **kwargs)

        def observe_skill(feature, command, request, **kwargs):
            assert feature == skill_trust._FEATURE and command == skill_trust._COMMAND

            def build_checked_request():
                wire = request()
                assert str(root) not in wire and "Synthetic" not in wire and "example.invalid" not in wire
                return wire

            original_dispatch = kwargs["on_dispatch"]

            def mark_dispatched():
                skill_dispatches.append(feature)
                original_dispatch()

            kwargs["on_dispatch"] = mark_dispatched
            return observed_skill(feature, command, build_checked_request, **kwargs)

        def observe_mcp(feature, command, request, **kwargs):
            assert feature == mcp_trust._MANIFEST_PROTOCOL.feature and command == mcp_trust._MANIFEST_PROTOCOL.command

            def build_checked_request():
                wire = request()
                assert str(root) not in wire and "synthetic-command" not in wire and "fixture" not in wire
                return wire

            original_dispatch = kwargs["on_dispatch"]

            def mark_dispatched():
                mcp_dispatches.append(feature)
                original_dispatch()

            kwargs["on_dispatch"] = mark_dispatched
            return observed_mcp(feature, command, build_checked_request, **kwargs)

        with (
            patch.object(manifest_native, "native_manifest_checks", return_value=None),
            patch.object(plugin_trust, "runtime_answer", return_value=None),
            patch.object(skill_trust, "runtime_answer", return_value=None),
            patch.object(mcp_trust, "runtime_answer", return_value=None),
        ):
            reference = _stable(scan_plugin(root, options))
        assert reference.trust_report is not None
        assert any(domain.domain == "skills" for domain in reference.trust_report.domains)
        assert any(domain.domain == "mcp" for domain in reference.trust_report.domains)
        with (
            patch.object(manifest, "run_manifest_checks", side_effect=AssertionError("legacy checks used")),
            patch.object(manifest_native, "native_manifest_checks", wraps=observed) as native,
            patch.object(plugin_trust, "runtime_answer", side_effect=observe_trust) as native_trust,
            patch.object(skill_trust, "runtime_answer", side_effect=observe_skill) as native_skill,
            patch.object(mcp_trust, "runtime_answer", side_effect=observe_mcp) as native_mcp,
        ):
            assert _stable(scan_plugin(root, options)) == reference
            native.assert_called_once_with(root)
            assert native_trust.call_count == 1
            assert trust_dispatches == [plugin_trust._FEATURE]
            assert native_skill.call_count == 1
            assert skill_dispatches == [skill_trust._FEATURE]
            assert native_mcp.call_count == 1
            assert mcp_dispatches == [mcp_trust._MANIFEST_PROTOCOL.feature]


if __name__ == "__main__":
    main()
