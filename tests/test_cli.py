"""Tests for CLI output formatting and argument parsing."""

import contextlib
import json
import shutil
import sys
import tempfile
import zipfile
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from codex_plugin_scanner import cli as cli_module
from codex_plugin_scanner.cli import format_json, format_text, main
from codex_plugin_scanner.models import IntegrationResult
from codex_plugin_scanner.rules import get_rule_spec as original_get_rule_spec
from codex_plugin_scanner.scanner import scan_plugin

FIXTURES = Path(__file__).parent / "fixtures"
NONEXISTENT_PLUGIN_DIR = Path("/nonexistent/plugin-dir").resolve()
EXPECTED_GOOD_PLUGIN_SCORE = 100


def test_internal_bounded_hook_dispatches_before_argument_parser(monkeypatch: pytest.MonkeyPatch) -> None:
    observed: list[str] = []
    monkeypatch.setattr("sys.frozen", True, raising=False)
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.cli.runtime_forward.run_stored_command",
        lambda argv: observed.extend(argv) or 7,
    )

    assert main(["__guard-bounded-hook", '{"harness":"grok"}']) == 7
    assert observed == ["__guard-bounded-hook", '{"harness":"grok"}']


def test_internal_bounded_hook_is_not_available_from_python_install(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delattr("sys.frozen", raising=False)

    with pytest.raises(SystemExit):
        main(["__guard-bounded-hook", "{}"])


class TestFormatJson:
    def test_good_plugin_json_output_has_expected_schema_and_category_structure(self):
        result = scan_plugin(FIXTURES / "good-plugin")
        output = format_json(result)
        parsed = json.loads(output)
        assert parsed["schema_version"] == "scan-result.v1"
        assert parsed["tool_version"]
        assert parsed["profile"] == "default"
        assert parsed["score"] == EXPECTED_GOOD_PLUGIN_SCORE
        assert parsed["grade"] == "A"
        assert parsed["ecosystems"] == ["codex"]
        assert len(parsed["packages"]) >= 1
        assert len(parsed["categories"]) == 7
        assert "timestamp" in parsed
        assert "pluginDir" in parsed
        assert "summary" in parsed
        assert "findings" in parsed

        cat = parsed["categories"][0]
        assert "name" in cat
        assert "score" in cat
        assert "max" in cat
        assert "checks" in cat
        check = cat["checks"][0]
        assert "name" in check
        assert "passed" in check
        assert "points" in check
        assert "maxPoints" in check
        assert "message" in check
        assert "findings" in check

    def test_bad_plugin_json(self):
        result = scan_plugin(FIXTURES / "bad-plugin")
        output = format_json(result)
        parsed = json.loads(output)
        assert parsed["score"] < 60
        assert parsed["summary"]["findings"]["high"] >= 1


class TestFormatText:
    def test_good_plugin_text_output_contains_summary_and_categories(self):
        result = scan_plugin(FIXTURES / "good-plugin")
        output = format_text(result)
        assert "Plugin Scanner" in output
        assert f"{result.score}/100" in output
        assert "Excellent" in output

        assert "Manifest Validation" in output
        assert "Security" in output
        assert "Final Score" in output

    def test_bad_plugin_output(self):
        result = scan_plugin(FIXTURES / "bad-plugin")
        output = format_text(result)
        assert f"{result.score}/100" in output
        assert "Failing" in output

    def test_integration_block_supports_multiple_integrations(self):
        result = scan_plugin(FIXTURES / "good-plugin")
        result = replace(
            result,
            integrations=(
                IntegrationResult(name="cisco-skill-scanner", status="enabled", message="Skill scan complete"),
                IntegrationResult(name="cisco-mcp-scanner", status="enabled", message="MCP scan complete"),
            ),
        )

        output = format_text(result)

        assert "cisco-skill-scanner" in output
        assert "cisco-mcp-scanner" in output


class TestMain:
    def test_scanner_program_detection_excludes_retired_codex_alias(self):
        assert cli_module._is_scanner_program("plugin-scanner") is True
        assert cli_module._is_scanner_program("plugin-ecosystem-scanner") is True
        assert cli_module._is_scanner_program("codex-plugin-scanner") is False

    def test_parser_accepts_cisco_mcp_scan(self):
        parser = cli_module._build_parser("plugin-scanner", program_mode="scanner")
        args = parser.parse_args(["scan", str(FIXTURES / "good-plugin"), "--cisco-mcp-scan", "on"])

        assert args.cisco_mcp_scan == "on"

    def test_scan_reports_shorter_static_evidence_lifetime(self, capsys):
        assert (
            main(
                [
                    "scan",
                    str(FIXTURES / "good-plugin"),
                    "--format",
                    "json",
                    "--evidence-max-age-hours",
                    "static=24",
                    "--evidence-max-age-hours",
                    "remote=2",
                ]
            )
            == 0
        )
        report = json.loads(capsys.readouterr().out)
        static = next(entry for entry in report["universal"]["evidence"] if entry["type"] == "static")
        assert datetime.fromisoformat(static["expiresAt"].replace("Z", "+00:00")) == (
            datetime.fromisoformat(static["collectedAt"].replace("Z", "+00:00")) + timedelta(hours=24)
        )

    @pytest.mark.parametrize(
        "arguments,message",
        [
            (["--format", "json", "--evidence-max-age-hours", "static=721"], "between 1 and 720 hours"),
            (["--format", "json", "--evidence-max-age-hours", "remote=0"], "between 1 and 24 hours"),
            (["--format", "json", "--evidence-max-age-hours", "runtime=1"], "static, behavior, or remote"),
            (
                ["--format", "json", "--evidence-max-age-hours", "static=24", "--evidence-max-age-hours", "static=8"],
                "once",
            ),
            (["--evidence-max-age-hours", "static=24"], "requires JSON output"),
        ],
    )
    def test_scan_rejects_invalid_evidence_lifetime(self, arguments, message, capsys):
        assert main(["scan", str(FIXTURES / "good-plugin"), *arguments]) == 1
        assert message in capsys.readouterr().err

    def test_diff_base_reports_a_missing_baseline(self, capsys):
        assert main(["scan", str(FIXTURES / "good-plugin"), "--diff-base", "missing-baseline.json"]) == 1
        assert "Could not read --diff-base" in capsys.readouterr().err

    def test_diff_base_emits_release_diff(self, tmp_path, capsys):
        baseline_path = tmp_path / "baseline.json"
        assert main(["scan", str(FIXTURES / "good-plugin"), "--format", "json", "--output", str(baseline_path)]) == 0
        capsys.readouterr()

        assert (
            main(
                [
                    "scan",
                    str(FIXTURES / "good-plugin"),
                    "--format",
                    "json",
                    "--diff-base",
                    str(baseline_path),
                ]
            )
            == 0
        )
        output = capsys.readouterr().out
        assert '"releaseDiff"' in output
        assert '"status": "unchanged"' in output

    def test_scan_help_explains_cisco_mcp_dependency_group(self, capsys):
        parser = cli_module._build_parser("plugin-scanner", program_mode="scanner")

        with contextlib.suppress(SystemExit):
            parser.parse_args(["scan", "--help"])

        output = capsys.readouterr().out

        assert "--cisco-mcp-scan" in output
        assert "cisco-mcp dependency group" in " ".join(output.split())
        assert "Python 3.11.4 or later" in " ".join(output.split())

    def test_scan_help_lists_common_workflows(self, capsys):
        parser = cli_module._build_parser("plugin-scanner", program_mode="scanner")

        with contextlib.suppress(SystemExit):
            parser.parse_args(["scan", "--help"])

        output = capsys.readouterr().out

        assert "Common workflows:" in output
        assert "plugin-scanner scan ./my-plugin" in output
        assert "Use --format json or --json in CI" in output

    def test_returns_0_for_good_plugin(self):
        rc = main([str(FIXTURES / "good-plugin")])
        assert rc == 0

    def test_returns_0_by_default(self):
        rc = main([str(FIXTURES / "bad-plugin")])
        assert rc == 0

    def test_returns_1_for_score_below_min(self):
        rc = main([str(FIXTURES / "bad-plugin"), "--min-score", "50"])
        assert rc == 1

    def test_returns_0_when_score_meets_min(self):
        rc = main([str(FIXTURES / "good-plugin"), "--min-score", "50"])
        assert rc == 0

    def test_returns_1_for_nonexistent_dir(self):
        rc = main(["/nonexistent/path/that/does/not/exist"])
        assert rc == 1

    def test_scan_and_lint_reject_nonexistent_directory_consistently(self, capsys):
        scan_rc = main(["scan", str(NONEXISTENT_PLUGIN_DIR), "--format", "json"])
        scan_captured = capsys.readouterr()

        lint_rc = main(["lint", str(NONEXISTENT_PLUGIN_DIR), "--format", "json"])
        lint_captured = capsys.readouterr()

        expected = f'Error: "{NONEXISTENT_PLUGIN_DIR}" is not a directory.'
        assert scan_rc == 1
        assert lint_rc == 1
        assert expected in scan_captured.err
        assert expected in lint_captured.err
        assert scan_captured.out == ""
        assert lint_captured.out == ""

    def test_scanner_human_outputs_stay_summary_first(self, capsys):
        scan_rc = main(["scan", str(FIXTURES / "good-plugin")])
        scan_output = capsys.readouterr().out

        lint_rc = main(["lint", str(FIXTURES / "good-plugin")])
        lint_output = capsys.readouterr().out

        verify_rc = main(["verify", str(FIXTURES / "good-plugin")])
        verify_output = capsys.readouterr().out

        assert scan_rc == 0
        assert lint_rc == 0
        assert verify_rc == 0
        assert "Plugin Scanner" in scan_output
        assert "Final Score" in scan_output
        assert "Lint profile" in lint_output
        assert "Verification: PASS" in verify_output
        assert '"schema_version"' not in scan_output
        assert '"policy_pass"' not in lint_output
        assert '"verify_pass"' not in verify_output

    def test_invalid_top_level_command_suggests_closest_match(self, capsys):
        with pytest.raises(SystemExit) as exc_info:
            main(["verfy"])

        assert exc_info.value.code == 2
        assert "Did you mean `verify`?" in capsys.readouterr().err

    def test_missing_relative_scan_target_keeps_legacy_scan_fallback(self, capsys):
        rc = main(["missing-plugin"])
        error_output = capsys.readouterr().err

        assert rc == 1
        assert "missing-plugin" in error_output
        assert "is not a directory." in error_output

    def test_returns_0_for_file_not_dir(self):
        rc = main([str(FIXTURES / "good-plugin" / "README.md")])
        assert rc == 1

    def test_json_flag(self, capsys):
        main([str(FIXTURES / "good-plugin"), "--json"])
        output = capsys.readouterr().out
        parsed = json.loads(output)
        assert parsed["score"] == EXPECTED_GOOD_PLUGIN_SCORE

    def test_output_flag(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "report.json"
            main([str(FIXTURES / "good-plugin"), "--format", "json", "--output", str(out_file)])
            content = out_file.read_text(encoding="utf-8")
            parsed = json.loads(content)
            assert parsed["score"] == EXPECTED_GOOD_PLUGIN_SCORE

    def test_output_flag_respects_text_format(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "report.txt"
            rc = main([str(FIXTURES / "good-plugin"), "--format", "text", "--output", str(out_file)])
            content = out_file.read_text(encoding="utf-8")
            assert rc == 0
            assert "Final Score" in content
            assert not content.lstrip().startswith("{")

    def test_min_score_boundary(self):
        rc = main([str(FIXTURES / "bad-plugin"), "--min-score", "38"])
        assert rc == 0

    def test_min_score_just_above(self):
        rc = main([str(FIXTURES / "bad-plugin"), "--min-score", "40"])
        assert rc == 1

    def test_version_flag(self, capsys):
        import contextlib

        with contextlib.suppress(SystemExit):
            main(["--version"])

    def test_list_ecosystems(self, capsys):
        rc = main(["--list-ecosystems"])
        output = capsys.readouterr().out
        assert rc == 0
        assert "codex" in output
        assert "claude" in output
        assert "gemini" in output
        assert "opencode" in output

    def test_text_mode_with_min_score_failure(self, capsys):
        expected_score = scan_plugin(FIXTURES / "bad-plugin").score
        main([str(FIXTURES / "bad-plugin"), "--min-score", "50"])
        captured = capsys.readouterr()
        # Should still produce text output
        assert f"{expected_score}/100" in captured.out

    def test_text_scan_emits_provenance_to_stderr(self, tmp_path, capsys):
        plugin_dir = tmp_path / "good-plugin"
        shutil.copytree(FIXTURES / "good-plugin", plugin_dir)
        baseline_path = plugin_dir / "baseline.txt"
        baseline_path.write_text("README_MISSING\n", encoding="utf-8")
        (plugin_dir / ".plugin-scanner.toml").write_text(
            """
[scanner]
profile = "default"
baseline_file = "baseline.txt"
""".strip()
            + "\n",
            encoding="utf-8",
        )

        rc = main([str(plugin_dir)])
        captured = capsys.readouterr()

        assert rc == 0
        assert "Policy profile: default" in captured.err
        assert f"Using config: {plugin_dir / '.plugin-scanner.toml'}" in captured.err
        assert f"Using baseline: {baseline_path}" in captured.err

    def test_text_scan_reports_missing_baseline_in_provenance(self, tmp_path, capsys):
        plugin_dir = tmp_path / "good-plugin"
        shutil.copytree(FIXTURES / "good-plugin", plugin_dir)
        baseline_path = plugin_dir / "baseline.txt"
        (plugin_dir / ".plugin-scanner.toml").write_text(
            """
[scanner]
profile = "default"
baseline_file = "baseline.txt"
""".strip()
            + "\n",
            encoding="utf-8",
        )

        rc = main([str(plugin_dir)])
        captured = capsys.readouterr()

        assert rc == 0
        assert f"Baseline not found: {baseline_path}" in captured.err
        assert f"Using baseline: {baseline_path}" not in captured.err

    def test_min_score_exact_boundary(self):
        # At exact boundary should pass (>=)
        rc = main([str(FIXTURES / "good-plugin"), "--min-score", str(EXPECTED_GOOD_PLUGIN_SCORE)])
        assert rc == 0

    def test_lint_list_rules(self, capsys):
        rc = main(["lint", "--list-rules"])
        output = capsys.readouterr().out
        assert rc == 0
        assert "HARDCODED_SECRET" in output
        assert "NPM_INSTALL_LIFECYCLE_SCRIPTS" in output

    def test_lint_explain(self, capsys):
        rc = main(["lint", "--explain", "CODEXIGNORE_MISSING"])
        output = capsys.readouterr().out
        assert rc == 0
        assert '"rule_id": "CODEXIGNORE_MISSING"' in output

    def test_lint_explain_npm_lifecycle_rule(self, capsys):
        assert main(["lint", "--explain", "NPM_INSTALL_LIFECYCLE_SCRIPTS"]) == 0
        rule = json.loads(capsys.readouterr().out)
        assert rule["default_severity"] == "info"
        assert rule["weight"] == 0
        assert rule["docs_url"].endswith("/npm-install-lifecycle-scripts.md")

    def test_lint_explain_unknown_rule_includes_hint(self, capsys):
        rc = main(["lint", "--explain", "NOT_A_REAL_RULE"])
        captured = capsys.readouterr()

        assert rc == 1
        assert "Unknown rule id: NOT_A_REAL_RULE" in captured.err
        assert "lint --list-rules" in captured.err

    def test_lint_fails_for_strict_profile(self):
        rc = main(["lint", str(FIXTURES / "bad-plugin"), "--profile", "strict-security"])
        assert rc == 1

    def test_lint_fix_generates_templates(self, tmp_path):
        (tmp_path / "plugin.json").write_text('{"name":"demo","path":"./skills"}', encoding="utf-8")
        rc = main(["lint", str(tmp_path), "--fix"])
        assert rc == 0
        assert (tmp_path / ".codexignore").exists()
        assert (tmp_path / "README.md").exists()

    def test_scan_with_strict_fails_when_findings_present(self):
        rc = main(["scan", str(FIXTURES / "bad-plugin"), "--strict"])
        assert rc == 1

    def test_lint_with_baseline_suppresses_rule(self, tmp_path, capsys):
        baseline = tmp_path / "baseline.txt"
        baseline.write_text("README_MISSING\n", encoding="utf-8")
        rc = main(["lint", str(FIXTURES / "minimal-plugin"), "--baseline", str(baseline), "--format", "json"])
        output = capsys.readouterr().out
        assert rc in (0, 1)
        assert "README_MISSING" not in output

    def test_lint_json_only_looks_up_rule_spec_once_per_finding(self, monkeypatch, capsys):
        lookup_count = 0

        def counting_get_rule_spec(rule_id: str):
            nonlocal lookup_count
            lookup_count += 1
            return original_get_rule_spec(rule_id)

        monkeypatch.setattr(cli_module, "get_rule_spec", counting_get_rule_spec)

        rc = main(["lint", str(FIXTURES / "bad-plugin"), "--format", "json"])
        output = json.loads(capsys.readouterr().out)

        assert rc in (0, 1)
        assert lookup_count == len(output["findings"])

    def test_verify_json(self, capsys):
        rc = main(["verify", str(FIXTURES / "good-plugin"), "--format", "json"])
        output = capsys.readouterr().out
        assert rc == 0
        parsed = json.loads(output)
        assert parsed["verify_pass"] is True

    def test_verify_rejects_nonexistent_directory(self, capsys):
        rc = main(["verify", str(NONEXISTENT_PLUGIN_DIR), "--format", "json"])
        captured = capsys.readouterr()
        assert rc == 1
        assert f'Error: "{NONEXISTENT_PLUGIN_DIR}" is not a directory.' in captured.err

    def test_verify_text_outputs_human_readable_summary(self, capsys):
        rc = main(["verify", str(FIXTURES / "good-plugin"), "--format", "text"])
        output = capsys.readouterr().out
        assert rc == 0
        assert "Verification: PASS" in output
        assert "manifest:" in output
        assert '"verify_pass"' not in output

    def test_scan_reports_severity_gate_failures(self, capsys):
        rc = main(["scan", str(FIXTURES / "bad-plugin"), "--fail-on-severity", "high"])
        captured = capsys.readouterr()
        assert rc == 1
        assert 'Findings met or exceeded the "high" severity threshold.' in captured.err

    def test_scan_reports_strict_failures(self, capsys):
        rc = main(["scan", str(FIXTURES / "bad-plugin"), "--strict"])
        captured = capsys.readouterr()
        assert rc == 1
        assert "Strict mode failed because findings were present." in captured.err

    def test_scan_reports_policy_failures(self, capsys):
        rc = main(["scan", str(FIXTURES / "bad-plugin"), "--profile", "strict-security"])
        captured = capsys.readouterr()
        assert rc == 1
        assert 'Policy profile "strict-security" failed.' in captured.err

    def test_scan_reports_min_score_failures_with_hint(self, capsys):
        rc = main(["scan", str(FIXTURES / "bad-plugin"), "--min-score", "50"])
        captured = capsys.readouterr()
        expected_score = scan_plugin(FIXTURES / "bad-plugin").score

        assert rc == 1
        assert f"Score {expected_score} is below threshold 50" in captured.err
        assert "hint:" in captured.err

    def test_json_min_score_failures_do_not_emit_text_hint(self, capsys):
        rc = main(["scan", str(FIXTURES / "bad-plugin"), "--min-score", "50", "--format", "json"])
        captured = capsys.readouterr()
        parsed = json.loads(captured.out)

        assert rc == 1
        assert parsed["score"] == scan_plugin(FIXTURES / "bad-plugin").score
        assert "hint:" not in captured.err

    def test_doctor_bundle(self, tmp_path):
        bundle = tmp_path / "doctor.json"
        rc = main(["doctor", str(FIXTURES / "good-plugin"), "--bundle", str(bundle)])
        assert rc == 0
        assert bundle.exists()

    def test_doctor_rejects_nonexistent_directory(self, capsys):
        rc = main(["doctor", str(NONEXISTENT_PLUGIN_DIR)])
        captured = capsys.readouterr()
        assert rc == 1
        assert f'Error: "{NONEXISTENT_PLUGIN_DIR}" is not a directory.' in captured.err

    def test_doctor_bundle_captures_stdio_artifacts(self, tmp_path):
        plugin_dir = tmp_path / "plugin"
        shutil.copytree(FIXTURES / "good-plugin", plugin_dir)
        (plugin_dir / ".mcp.json").write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "echo": {
                            "command": sys.executable,
                            "args": [
                                "-u",
                                "-c",
                                "import sys; print('doctor-out'); print('doctor-err', file=sys.stderr)",
                            ],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        bundle = tmp_path / "doctor-bundle.zip"

        rc = main(["doctor", str(plugin_dir), "--bundle", str(bundle)])

        assert rc == 0
        with zipfile.ZipFile(bundle) as archive:
            report = json.loads(archive.read("doctor-report.json").decode("utf-8"))
            stderr_log = archive.read("stderr.log").decode("utf-8")
            stdout_log = archive.read("stdout.log").decode("utf-8")
            timeout_markers = archive.read("timeout-markers.txt").decode("utf-8")
        assert any(case["classification"] == "safety-skip" for case in report["cases"])
        assert stderr_log == ""
        assert stdout_log == ""
        assert "none" in timeout_markers

    def test_submit_writes_artifact(self, tmp_path):
        artifact = tmp_path / "plugin-quality.json"
        rc = main(["submit", str(FIXTURES / "good-plugin"), "--attest", str(artifact)])
        assert rc == 0
        parsed = json.loads(artifact.read_text(encoding="utf-8"))
        assert parsed["schema_version"] == "plugin-quality.v1"

    def test_scan_json_reports_repository_scope_for_marketplace_repo(self, capsys):
        rc = main(["scan", str(FIXTURES / "multi-plugin-repo"), "--format", "json"])
        assert rc == 0
        parsed = json.loads(capsys.readouterr().out)
        assert parsed["scope"] == "repository"
        assert parsed["repository"]["localPluginCount"] == 2
        assert len(parsed["plugins"]) == 2
        assert parsed["skippedTargets"][0]["name"] == "remote-plugin"

    def test_submit_blocks_on_verify_fail(self, tmp_path):
        artifact = tmp_path / "plugin-quality.json"
        rc = main(["submit", str(FIXTURES / "bad-plugin"), "--attest", str(artifact)])
        assert rc == 1

    def test_submit_rejects_nonexistent_directory(self, tmp_path, capsys):
        artifact = tmp_path / "plugin-quality.json"
        rc = main(["submit", str(NONEXISTENT_PLUGIN_DIR), "--attest", str(artifact)])
        captured = capsys.readouterr()
        assert rc == 1
        assert f'Error: "{NONEXISTENT_PLUGIN_DIR}" is not a directory.' in captured.err

    def test_scan_json_uses_effective_score_as_primary_score(self, tmp_path, capsys):
        plugin_dir = tmp_path / "plugin"
        shutil.copytree(FIXTURES / "good-plugin", plugin_dir)
        (plugin_dir / "README.md").unlink()
        baseline = tmp_path / "baseline.txt"
        baseline.write_text("README_MISSING\n", encoding="utf-8")

        rc = main(
            [
                "scan",
                str(plugin_dir),
                "--format",
                "json",
                "--baseline",
                str(baseline),
            ]
        )
        payload = json.loads(capsys.readouterr().out)

        assert rc == 0
        assert payload["score"] == payload["effective_score"]
        assert payload["raw_score"] < payload["effective_score"]

    def test_submit_artifact_uses_effective_score_as_primary_score(self, tmp_path):
        plugin_dir = tmp_path / "plugin"
        shutil.copytree(FIXTURES / "good-plugin", plugin_dir)
        (plugin_dir / "README.md").unlink()
        baseline = tmp_path / "baseline.txt"
        baseline.write_text("README_MISSING\n", encoding="utf-8")
        artifact = tmp_path / "plugin-quality.json"

        rc = main(
            [
                "submit",
                str(plugin_dir),
                "--baseline",
                str(baseline),
                "--min-score",
                "0",
                "--attest",
                str(artifact),
            ]
        )
        payload = json.loads(artifact.read_text(encoding="utf-8"))

        assert rc == 0
        assert payload["scan"]["score"] == payload["scan"]["effective_score"]
        assert payload["scan"]["raw_score"] < payload["scan"]["effective_score"]
