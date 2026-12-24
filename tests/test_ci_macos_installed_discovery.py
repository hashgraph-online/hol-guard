"""Keep the installed macOS check quick on pull requests and exact before a release."""

from __future__ import annotations

import os
import subprocess
from fnmatch import fnmatchcase

import pytest
import yaml

from scripts.ci.compiler_state import RECIPES, WARM_WORKFLOW
from tests.support.ci_workflow import ROOT, step_index

WORKFLOW = ROOT / ".github/workflows/extension-discovery-macos-ci.yml"
ORDINARY = "github.base_ref == 'main' && !startsWith(github.head_ref, 'release-please--')"
FAST = "env.HOL_GUARD_CI_FAST_NATIVE == 'true'"
ON_A_MAC = "env.HOL_GUARD_CI_FAST_NATIVE != 'true'"


def _workflow() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def test_ordinary_pull_requests_compile_the_stamped_program_on_linux() -> None:
    """Compile on Linux from main's saved state, with this commit's own stamp."""
    workflow = _workflow()
    assert workflow["env"]["HOL_GUARD_CI_FAST_NATIVE"] == f"${{{{ {ORDINARY} }}}}"
    job = workflow["jobs"]["macos-discovery-runtime"]
    # Only finding the saved state needs to read this repository's workflow runs.
    assert job["permissions"] == {"contents": "read", "actions": "read"}
    assert workflow["permissions"] == {"contents": "read"}
    assert "permissions" not in workflow["jobs"]["macos-installed-discovery"]
    assert job["if"] == ORDINARY
    assert job["runs-on"] == "ubuntu-24.04"
    steps = job["steps"]
    build = next(step for step in steps if step.get("uses") == "./.github/actions/fast-native-runtime")
    assert build["with"] == {
        "darwin": "true",
        "package-version": "${{ steps.package.outputs.version }}",
        "build-sha": "${{ github.sha }}",
    }
    upload = next(step for step in steps if step.get("uses", "").startswith("actions/upload-artifact@"))
    assert upload["with"]["path"] == "rust/target/release/hol-guard-runtime.bundle.zst"
    assert upload["with"]["if-no-files-found"] == "error"
    # Rerunning only the Mac job some days later still finds the program.
    assert upload["with"]["retention-days"] == 7


def test_every_installed_check_still_runs_on_a_mac() -> None:
    """No check depends on how the program was built."""
    job = _workflow()["jobs"]["macos-installed-discovery"]
    assert job["runs-on"] == "macos-15"
    assert job["needs"] == "macos-discovery-runtime"
    steps = job["steps"]
    first = step_index(steps, "Check installed native discovery and snapshot replay")
    checks = steps[first:]
    assert len(checks) == 16
    assert all("if" not in step for step in checks)
    # The wheel names this commit, whichever machine compiled the program.
    assert 'test "$(jq -r \'.build_sha\' <<<"$caps")" = "$GITHUB_SHA"' in checks[0]["run"]


@pytest.mark.parametrize(
    ("compiled", "expected", "passes"),
    [
        ("success", "success", True),
        ("skipped", "skipped", True),
        ("failure", "success", False),
        ("skipped", "success", False),
        ("success", "skipped", False),
    ],
)
def test_a_failed_compile_fails_the_check_on_the_mac(compiled: str, expected: str, passes: bool) -> None:
    """GitHub counts a skipped job as passed, so the job runs and fails instead."""
    job = _workflow()["jobs"]["macos-installed-discovery"]
    assert job["if"] == "${{ !cancelled() }}"
    guard = job["steps"][0]
    assert guard["env"] == {
        "COMPILED": "${{ needs.macos-discovery-runtime.result }}",
        "EXPECTED": f"${{{{ {FAST} && 'success' || 'skipped' }}}}",
    }
    environment = {**os.environ, "COMPILED": compiled, "EXPECTED": expected}
    assert (subprocess.run(["bash", "-e", "-c", guard["run"]], env=environment).returncode == 0) is passes


def test_a_change_to_how_the_program_is_compiled_runs_the_check() -> None:
    """Run for every file that chooses the compile, its saved state or the link."""
    paths = _workflow()[True]["pull_request"]["paths"]
    # The workflow that saves main's state does not run on a pull request.
    for name in set(RECIPES["macos-runtime"]) - {WARM_WORKFLOW}:
        assert any(fnmatchcase(name, path) for path in paths), name


def test_the_release_pull_request_builds_the_optimized_program_on_a_mac() -> None:
    """Link a Linux build only for ordinary pull requests, and never both ways."""
    steps = _workflow()["jobs"]["macos-installed-discovery"]["steps"]
    linked = step_index(steps, "Link the exactly stamped macOS runtime")
    built = step_index(steps, "Build the exactly stamped macOS runtime")
    assert linked < built
    assert "darwin_cross.py link" in steps[linked]["run"]
    assert "cargo build --manifest-path rust/Cargo.toml --locked --release" in steps[built]["run"]
    assert {step["name"] for step in steps if step.get("if") == FAST} == {
        "Download the runtime that a Linux machine compiled",
        "Link the exactly stamped macOS runtime",
    }
    assert [
        step.get("name", step.get("uses", "").partition("@")[0]) for step in steps if step.get("if") == ON_A_MAC
    ] == [
        "./.github/actions/setup-rust",
        "mozilla-actions/sccache-action",
        "Build the exactly stamped macOS runtime",
    ]


def test_only_the_unpublished_program_may_be_larger() -> None:
    """Keep the published size limit on the optimized program."""
    steps = _workflow()["jobs"]["macos-installed-discovery"]["steps"]
    run = steps[step_index(steps, "Check installed native discovery")]["run"]
    assert run.count("--max-runtime-bytes") == 1
    line = next(line for line in run.splitlines() if "--max-runtime-bytes" in line)
    assert line.strip().startswith('if [ "$HOL_GUARD_CI_FAST_NATIVE" = true ]; then')
