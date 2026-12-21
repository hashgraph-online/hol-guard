"""Tests for operational-security checks."""

import json
import tempfile
from pathlib import Path

import pytest

from codex_plugin_scanner.checks.operational_security import (
    NPM_INSTALL_SCRIPT_CHECK,
    check_dependabot_configured,
    check_dependency_lockfiles,
    check_no_privileged_untrusted_checkout,
    check_npm_install_scripts,
    run_operational_security_checks,
)
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin


def _write_file(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_operational_checks_not_applicable_without_surface():
    with tempfile.TemporaryDirectory() as tmpdir:
        results = run_operational_security_checks(Path(tmpdir))
        assert sum(check.points for check in results) == 0
        assert sum(check.max_points for check in results) == 0


def test_operational_scan_reports_npm_install_scripts_without_exposing_commands(tmp_path: Path):
    _write_file(tmp_path / "mcp.json", '{"mcpServers":{"example":{"url":"https://example.test/mcp"}}}')
    _write_file(tmp_path / "package.json", '{"scripts":{"test":"echo unit"}}')
    baseline = scan_plugin(tmp_path)
    _write_file(
        tmp_path / "package.json",
        json.dumps(
            {
                "scripts": {
                    "postinstall": "echo fixture-private-command",
                    "prepare": "echo build",
                    "test": "echo unit",
                },
            }
        ),
    )

    result = scan_plugin(tmp_path)
    (check,) = (
        check for category in result.categories for check in category.checks if check.name == NPM_INSTALL_SCRIPT_CHECK
    )

    assert check.completed and check.passed and check.max_points == 0
    assert result.score == baseline.score
    (finding,) = check.findings
    assert finding.rule_id == "NPM_INSTALL_LIFECYCLE_SCRIPTS"
    assert finding.severity.value == "info"
    assert finding.file_path == "package.json"
    assert "postinstall, prepare" in finding.description
    assert "fixture-private-command" not in repr(check)
    assert "echo unit" not in repr(check)


def test_npm_install_script_check_reports_partial_data_and_keeps_known_hooks(tmp_path: Path):
    _write_file(tmp_path / "package.json", '{"scripts":{"install":false,"prepare":"echo build"}}')

    check = check_npm_install_scripts(tmp_path)

    assert check.applicable and not check.completed
    (finding,) = check.findings
    assert "prepare" in finding.description


@pytest.mark.parametrize(
    ("manifest", "expected_paths"),
    [
        ("{}", ["binding.gyp"]),
        ('{"scripts":{"postinstall":"echo setup"}}', ["binding.gyp", "package.json"]),
        ('{"scripts":{"preinstall":"echo setup"}}', ["package.json"]),
        ('{"scripts":{"install":"echo setup"}}', ["package.json"]),
        ('{"scripts":{"install":"  "}}', []),
        ('{"gypfile":false}', []),
    ],
)
def test_npm_native_build_reports_install_default_in_scan(tmp_path: Path, manifest: str, expected_paths: list[str]):
    _write_file(tmp_path / "mcp.json", '{"mcpServers":{"example":{"url":"https://example.test/mcp"}}}')
    _write_file(tmp_path / "package.json", manifest)
    options = ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off")
    baseline = scan_plugin(tmp_path, options)
    _write_file(tmp_path / "binding.gyp", '{"targets":[{"target_name":"fixture_build"}]}')

    result = scan_plugin(tmp_path, options)
    assert result.score == baseline.score
    findings = [finding for finding in result.findings if finding.rule_id == "NPM_INSTALL_LIFECYCLE_SCRIPTS"]
    assert sorted(finding.file_path or "" for finding in findings) == expected_paths
    assert all(finding.severity.value == "info" for finding in findings)
    assert "fixture_build" not in json.dumps(build_json_payload(result))


@pytest.mark.parametrize(
    ("scripts", "expected_paths"),
    [(5, ["binding.gyp"]), (None, []), ({"install": 5}, ["binding.gyp"])],
)
def test_invalid_install_declaration_leaves_coverage_incomplete(
    tmp_path: Path, scripts: object, expected_paths: list[str]
):
    _write_file(tmp_path / "package.json", json.dumps({"scripts": scripts}))
    _write_file(tmp_path / "binding.gyp", "{}")

    check = check_npm_install_scripts(tmp_path)

    assert check.applicable and not check.completed
    assert [finding.file_path for finding in check.findings] == expected_paths


def test_npm_install_script_check_leaves_symbolic_native_build_incomplete(tmp_path: Path):
    _write_file(tmp_path / "package.json", "{}")
    _write_file(tmp_path / "other.gyp", "{}")
    (tmp_path / "binding.gyp").symlink_to("other.gyp")

    check = check_npm_install_scripts(tmp_path)

    assert check.applicable and not check.completed and not check.findings


def test_repository_report_includes_child_npm_install_script_evidence(tmp_path: Path) -> None:
    _write_file(
        tmp_path / ".agents/plugins/marketplace.json",
        '{"name":"repo","plugins":[{"name":"demo","source":{"source":"local","path":"./demo"}}]}',
    )
    _write_file(tmp_path / "demo/.codex-plugin/plugin.json", '{"name":"demo","version":"1.0.0"}')
    _write_file(tmp_path / "package.json", '{"name":"repo"}')
    manifest = tmp_path / "demo/package.json"
    _write_file(manifest, '{"scripts":{"postinstall":"echo fixture-command"}}')
    options = ScanOptions(ecosystem="codex", cisco_mcp_scan="off", cisco_skill_scan="off")

    result = scan_plugin(tmp_path, options)
    assert result.scope == "repository"
    (finding,) = [item for item in result.findings if item.rule_id == "NPM_INSTALL_LIFECYCLE_SCRIPTS"]
    assert finding.file_path == "demo/package.json"
    report = build_json_payload(result)
    assert "fixture-command" not in json.dumps(report)
    coverage = report["universal"]["coverage"]

    _write_file(manifest, '{"scripts":{"postinstall":false}}')
    partial = build_json_payload(scan_plugin(tmp_path, options))["universal"]["coverage"]
    assert partial["applicableCheckCount"] == coverage["applicableCheckCount"]
    assert partial["completedCheckCount"] == coverage["completedCheckCount"] - 1


def test_npm_install_script_check_rejects_symlinked_manifest(tmp_path: Path):
    _write_file(tmp_path / "other.json", '{"scripts":{"install":"echo outside-scan"}}')
    (tmp_path / "package.json").symlink_to("other.json")

    check = check_npm_install_scripts(tmp_path)

    assert check.applicable and not check.completed and not check.findings


def test_operational_checks_pass_for_hardened_workflows():
    with tempfile.TemporaryDirectory() as tmpdir:
        plugin_dir = Path(tmpdir)
        _write_file(
            plugin_dir / ".github" / "workflows" / "ci.yml",
            """
            on:
              pull_request:
              push:
                branches: [main]
            jobs:
              test:
                permissions:
                  contents: read
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
            """,
        )
        _write_file(
            plugin_dir / ".github" / "dependabot.yml",
            """
            version: 2
            updates:
              - package-ecosystem: "github-actions"
                directory: "/"
                schedule:
                  interval: "weekly"
            """,
        )
        _write_file(plugin_dir / "package.json", '{"name": "fixture", "version": "1.0.0"}')
        _write_file(
            plugin_dir / "package-lock.json",
            '{"name":"fixture","lockfileVersion":3,"packages":{"":{"name":"fixture","version":"1.0.0"}}}',
        )

        results = run_operational_security_checks(plugin_dir)

        assert all(check.passed for check in results)
        assert sum(check.points for check in results) == 20
        assert sum(check.max_points for check in results) == 20


def test_operational_checks_flag_common_workflow_risks():
    with tempfile.TemporaryDirectory() as tmpdir:
        plugin_dir = Path(tmpdir)
        _write_file(
            plugin_dir / ".github" / "workflows" / "ci.yml",
            """
            on:
              pull_request_target:
            permissions: write-all
            jobs:
              test:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v5
                    with:
                      ref: ${{ github.event.pull_request.head.sha }}
            """,
        )
        _write_file(plugin_dir / "package.json", '{"name": "fixture", "version": "1.0.0"}')

        results = run_operational_security_checks(plugin_dir)
        names = {check.name: check for check in results}

        assert names["Third-party GitHub Actions pinned to SHAs"].passed is False
        finding = names["Third-party GitHub Actions pinned to SHAs"].findings[0]
        assert (finding.file_path, finding.line_number) == (".github/workflows/ci.yml", 9)
        assert names["No write-all GitHub Actions permissions"].passed is False
        assert names["No privileged untrusted checkout patterns"].passed is False
        assert names["Dependabot configured for automation surfaces"].passed is False
        assert names["Dependency manifests have lockfiles"].passed is False


_WORKFLOW_RUN_IF_GUARD = """
name: Monitor
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
permissions:
  contents: read
jobs:
  monitor:
    if: github.event.workflow_run.head_repository.full_name == github.repository && \
github.event.workflow_run.head_branch == 'main'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
"""


def _untrusted_checkout_result(plugin_dir: Path, content: str):
    _write_file(plugin_dir / ".github" / "workflows" / "monitor.yml", content)
    return check_no_privileged_untrusted_checkout(plugin_dir)


def _assert_untrusted_checkout_passes(result) -> None:
    assert result.passed is True
    assert result.points == 5
    assert result.max_points == 5
    assert result.findings == ()


def _assert_untrusted_checkout_flagged(result) -> None:
    assert result.passed is False
    assert result.points == 0
    assert result.max_points == 5
    assert [finding.rule_id for finding in result.findings] == ["GITHUB_ACTIONS_UNTRUSTED_CHECKOUT"]


def test_workflow_run_if_guard_with_default_checkout_is_not_untrusted(tmp_path: Path):
    _assert_untrusted_checkout_passes(_untrusted_checkout_result(tmp_path, _WORKFLOW_RUN_IF_GUARD))


def test_workflow_run_if_guard_with_explicit_main_ref_is_not_untrusted(tmp_path: Path):
    content = _WORKFLOW_RUN_IF_GUARD.replace(
        "          persist-credentials: false\n",
        "          persist-credentials: false\n          ref: main\n",
    )
    _assert_untrusted_checkout_passes(_untrusted_checkout_result(tmp_path, content))


def test_workflow_run_head_branch_in_comment_or_step_if_is_not_untrusted(tmp_path: Path):
    content = """
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
jobs:
  monitor:
    runs-on: ubuntu-latest
    steps:
      # github.event.workflow_run.head_branch is only documented here
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        if: github.event.workflow_run.head_sha != '' && github.event.pull_request.head.ref != ''
        with:
          persist-credentials: false
"""
    _assert_untrusted_checkout_passes(_untrusted_checkout_result(tmp_path, content))


@pytest.mark.parametrize(
    ("trigger", "ref"),
    [
        ("pull_request_target", "${{ github.event.pull_request.head.sha }}"),
        ("pull_request_target", "${{ github.event.pull_request.head.ref }}"),
        ("workflow_run", "${{ github.event.workflow_run.head_sha }}"),
        ("workflow_run", "${{ github.event.workflow_run.head_branch }}"),
    ],
)
def test_privileged_checkout_with_untrusted_ref_is_flagged(tmp_path: Path, trigger: str, ref: str):
    content = f"""
on:
  {trigger}:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          ref: {ref}
"""
    _assert_untrusted_checkout_flagged(_untrusted_checkout_result(tmp_path, content))


def test_privileged_git_checkout_of_workflow_run_head_sha_is_flagged(tmp_path: Path):
    content = """
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: git checkout ${{ github.event.workflow_run.head_sha }}
"""
    _assert_untrusted_checkout_flagged(_untrusted_checkout_result(tmp_path, content))


def test_privileged_checkout_ref_from_tainted_env_is_flagged(tmp_path: Path):
    content = """
on:
  pull_request_target:
env:
  REF: ${{ github.event.pull_request.head.sha }}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          ref: ${{ env.REF }}
"""
    _assert_untrusted_checkout_flagged(_untrusted_checkout_result(tmp_path, content))


def test_privileged_git_checkout_of_tainted_env_is_flagged(tmp_path: Path):
    content = """
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      REF: ${{ github.event.workflow_run.head_branch }}
    steps:
      - run: git checkout "$REF"
"""
    _assert_untrusted_checkout_flagged(_untrusted_checkout_result(tmp_path, content))


def test_malformed_privileged_workflow_with_untrusted_checkout_fails_closed(tmp_path: Path):
    content = """
on:
  workflow_run:
    workflows: [CI
jobs:
  build:
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          ref: ${{ github.event.workflow_run.head_sha }}
"""
    _assert_untrusted_checkout_flagged(_untrusted_checkout_result(tmp_path, content))


def test_pull_request_checkout_of_head_sha_is_not_privileged(tmp_path: Path):
    content = """
on:
  pull_request:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          ref: ${{ github.event.pull_request.head.sha }}
"""
    _assert_untrusted_checkout_passes(_untrusted_checkout_result(tmp_path, content))


def test_dependabot_accepts_single_quoted_github_actions_ecosystem():
    with tempfile.TemporaryDirectory() as tmpdir:
        plugin_dir = Path(tmpdir)
        _write_file(
            plugin_dir / ".github" / "workflows" / "ci.yml",
            """
            on:
              push:
            jobs:
              test:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
            """,
        )
        _write_file(
            plugin_dir / ".github" / "dependabot.yml",
            """
            version: 2
            updates:
              - package-ecosystem: 'github-actions'
                directory: "/"
                schedule:
                  interval: weekly
            """,
        )

        result = check_dependabot_configured(plugin_dir)

        assert result.passed is True
        assert result.points == 3


@pytest.mark.parametrize(
    ("content", "pinned"),
    [
        ("sample==1.*", False),
        ("sample==1.0,!=1.0.1", False),
        ("sample==1.0\n-e ./local", False),
        ("sample==1.0\n--requirement other.txt", False),
        ("sample==1.0\n# note \\\nother>=1", False),
        ("--no-index\n--find-links ./wheels\nsample==1.0", True),
        ("--no-index --find-links ./wheels\nsample==1.0", True),
        ('--find-links "./my wheels"\nsample==1.0', True),
        ('--find-links "./my wheels\nsample==1.0', False),
        ("sample==1.0\n--find-links ./wheels\\\n# note\nother>=1", False),
        ("--no-index --requirement other.txt\nsample==1.0", False),
        ("--find-links --no-index\nsample==1.0", False),
        ("sample==1.0 --hash sha256:" + "a" * 64, True),
        ("--require-hashes\nsample==1.0 \\\n --hash=sha256:" + "a" * 64 + " \\\n --hash=sha512:" + "b" * 128, True),
        ("--require-hashes\n# no packages", False),
        ("sample @ file:./sample.whl", False),
        ("sample==1.0 --hash=sha256:abc", False),
        ("sample==1.0 --hash=sha256:" + "a" * 64, True),
        ("sample[extra] == 1.0rc1 \\\n    --hash=sha256:" + "b" * 64 + "  # release", True),
        ("sample==1.0 --hash=sha256:" + "c" * 64 + "\nother>=1", False),
    ],
)
def test_requirement_pin_credit(tmp_path, content, pinned):
    _write_file(tmp_path / "requirements.txt", content)
    result = check_dependency_lockfiles(tmp_path)
    assert result.passed is pinned
    assert result.points == (3 if pinned else 0)


@pytest.mark.parametrize(
    ("data", "pinned"),
    [
        (b"# -*- coding: latin-1 -*-\n# caf\xe9\nsample==1.0", True),
        (b"# index\n# coding: cp1252\n# \x80\nsample==1.0", True),
        (b"\xef\xbb\xbfsample==1.0", True),
        (b"# coding: unknown-encoding\nsample==1.0", False),
        (b"# coding: utf-8\n# \xff\nsample==1.0", False),
        (b"# coding: base64_codec\nsample==1.0", False),
    ],
)
def test_requirement_encoding(tmp_path, data, pinned):
    (tmp_path / "requirements.txt").write_bytes(data)
    assert check_dependency_lockfiles(tmp_path).passed is pinned


def test_pinned_prefix_does_not_earn_credit_for_an_oversized_file(tmp_path):
    from codex_plugin_scanner.path_support import DEFAULT_SAFE_READ_LIMIT_BYTES

    _write_file(tmp_path / "requirements.txt", "sample==1.0\n#" + "a" * DEFAULT_SAFE_READ_LIMIT_BYTES)
    assert not check_dependency_lockfiles(tmp_path).passed


def test_oversized_logical_option_is_rejected_before_tokenization(tmp_path, monkeypatch):
    def unexpected_split(*args, **kwargs):
        pytest.fail("overlong option reached shell tokenization")

    monkeypatch.setattr("shlex.split", unexpected_split)
    path = "a" * 2200
    _write_file(tmp_path / "requirements.txt", f'--find-links "{path}\\\n{path}"\nsample==1.0')
    assert not check_dependency_lockfiles(tmp_path).passed


def test_dependency_lockfiles_accept_pinned_requirements_with_pyproject():
    with tempfile.TemporaryDirectory() as tmpdir:
        plugin_dir = Path(tmpdir)
        _write_file(plugin_dir / "pyproject.toml", '[project]\nname = "fixture"\nversion = "1.0.0"\n')
        _write_file(plugin_dir / "requirements.txt", "requests==2.32.3\nrich==13.9.4\n")

        result = check_dependency_lockfiles(plugin_dir)

        assert result.passed is True
        assert result.points == 3
