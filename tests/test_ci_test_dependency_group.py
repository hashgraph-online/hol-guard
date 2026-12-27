"""Test workers retain their tools without downloading the type-checker runtime."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from tests.support.ci_workflow import expand_ci_job_actions

ROOT = Path(__file__).resolve().parents[1]


def test_test_workers_select_the_frozen_group_without_default_dev_dependencies() -> None:
    """Verify test workers select the frozen group without default dev dependencies."""
    for filename in ("setup-ci-python", "native-regression"):
        action = expand_ci_job_actions(yaml.safe_load((ROOT / f".github/actions/{filename}/action.yml").read_text()))
        commands = "\n".join(step.get("run", "") for step in action["runs"]["steps"])
        assert "uv sync --frozen --no-dev --group ci-test" in commands
        assert "--extra dev" not in commands
    workflow = expand_ci_job_actions(yaml.safe_load((ROOT / ".github/workflows/nightly-native.yml").read_text()))
    for job in ("linux-build", "linux-proof", "windows-build", "windows-proof"):
        commands = "\n".join(step.get("run", "") for step in workflow["jobs"][job]["steps"])
        assert "uv sync --frozen --no-dev --group ci-test" in commands
    proof_setup = (ROOT / "scripts/ci/install-native-proof-dependencies.sh").read_text()
    assert "extras=(--group ci-test)" in proof_setup
    assert "--frozen --no-dev --no-install-project" in proof_setup


@pytest.mark.parametrize("job", ["compatibility", "cross-platform"])
def test_compatibility_workers_select_the_frozen_test_group(job: str) -> None:
    """Verify compatibility workers select the frozen test group."""
    workflow = expand_ci_job_actions(yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text()))
    commands = "\n".join(step.get("run", "") for step in workflow["jobs"][job]["steps"])
    assert "uv sync --frozen --no-dev --group ci-test --python ${{ matrix.python-version }}" in commands
    assert "--extra dev" not in commands
    assert "uv run --no-sync pytest" in commands


def test_windows_source_dating_runs_without_waiting_for_a_build() -> None:
    """These checks build nothing, and the job that waits for a build must not repeat them."""
    jobs = expand_ci_job_actions(yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text()))["jobs"]
    job = jobs["windows-source-dating"]
    commands = "\n".join(step.get("run", "") for step in job["steps"])
    assert job["needs"] == "plan"
    assert job["runs-on"] == "windows-latest"
    assert "--noconftest" in commands
    assert "uv sync --frozen --no-dev --group ci-test" in commands
    for name in ("test_ci_source_ids", "test_ci_source_identity_windows", "test_ci_source_workers"):
        assert f"tests/{name}.py" in commands
        assert not any(name in step.get("run", "") for step in jobs["cross-platform"]["steps"])


def test_reporting_and_optional_workers_preserve_their_dependency_boundaries() -> None:
    """Verify reporting and optional workers preserve their dependency boundaries."""
    jobs = expand_ci_job_actions(yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text()))["jobs"]
    commands = {name: "\n".join(step.get("run", "") for step in job["steps"]) for name, job in jobs.items()}
    assert "uv sync --frozen --no-dev --group ci-test --python ${{ env.CI_PYTHON_VERSION }}" in commands["sonar"]
    assert (
        "uv sync --frozen --no-dev --group ci-test --extra cisco --group cisco-mcp --python 3.13"
        in commands["cisco-full"]
    )
    assert "uv sync --frozen --no-dev --group ci-test --extra mdm-build" in commands["windows-packaged-daemon"]
    assert "uv sync --frozen --extra dev" in commands["quality"]


def test_staged_evaluator_wheel_selects_test_tools_without_installing_the_source_project() -> None:
    """Verify staged evaluator wheel selects test tools without installing the source project."""
    workflow = expand_ci_job_actions(yaml.safe_load((ROOT / ".github/workflows/evaluation-wheel-ci.yml").read_text()))
    commands = "\n".join(step.get("run", "") for step in workflow["jobs"]["staged-evaluator-wheel"]["steps"])
    assert "uv sync --frozen --no-dev --group ci-test --no-install-project --python 3.12" in commands
    assert "--extra dev" not in commands
    assert "uv build --wheel" in commands
    assert "--no-deps evaluation-dist/*.whl" in commands


def test_staged_evaluator_compiler_uses_a_fast_non_shipping_profile() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/evaluation-wheel-ci.yml").read_text())
    environment = workflow["env"]
    assert environment["CARGO_PROFILE_RELEASE_OPT_LEVEL"] == "0"
    assert environment["CARGO_PROFILE_RELEASE_LTO"] == "false"
    assert environment["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"] == "16"
    job = workflow["jobs"]["staged-evaluator-wheel"]
    assert job["timeout-minutes"] == 15
    assert job["strategy"]["fail-fast"] is False
    matrix_os = job["strategy"]["matrix"]["os"]
    assert "github.event_name == 'pull_request'" in matrix_os
    assert '["ubuntu-24.04"]' in matrix_os
    assert '["ubuntu-24.04", "macos-15"]' in matrix_os
    verification = next(step for step in job["steps"] if step.get("name", "").startswith("Verify installed"))
    assert "-I scripts/ci/check_evaluation_wheel.py" in verification["run"]
    assert not verification.get("continue-on-error", False)
    # The distribution profile remains authoritative.
    release = (ROOT / "rust/Cargo.toml").read_text().split("[profile.release]", 1)[1].split("[", 1)[0]
    assert 'opt-level = "s"' in release
    assert 'lto = "fat"' in release
    assert "codegen-units = 1" in release


def test_coverage_cache_keeps_prebuilt_wheels_for_read_only_workers() -> None:
    """Verify coverage cache keeps prebuilt wheels for read only workers."""
    action = expand_ci_job_actions(yaml.safe_load((ROOT / ".github/actions/setup-ci-python/action.yml").read_text()))
    uv_steps = [step for step in action["runs"]["steps"] if step.get("uses", "").startswith("astral-sh/setup-uv@")]
    assert len(uv_steps) == 2
    assert all(step["with"]["prune-cache"] is False for step in uv_steps)
    assert all(step["with"]["save-cache"] == "${{ inputs.save-cache }}" for step in uv_steps)
    assert action["inputs"]["save-cache"]["default"] == "false"
    jobs = expand_ci_job_actions(yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text()))["jobs"]
    producer = next(
        step
        for step in jobs["native-command-evaluators"]["steps"]
        if step.get("uses") == "./.github/actions/setup-ci-python"
    )
    consumer = next(
        step for step in jobs["coverage"]["steps"] if step.get("uses") == "./.github/actions/setup-ci-python"
    )
    assert producer["with"]["save-cache"] == "true"
    assert consumer["with"].get("save-cache", "false") == "false"
    assert producer["with"]["python-version"] == consumer["with"]["python-version"]
    assert producer["with"]["cache-dependency-glob"] == consumer["with"]["cache-dependency-glob"]
    assert "native-command-evaluators" in jobs["coverage"]["needs"]


@pytest.mark.skipif(os.name == "nt", reason="macOS proof setup executes in Bash")
@pytest.mark.parametrize("proof", ["default", "pi", "extensions", "performance"])
def test_macos_proof_setup_preserves_its_dependency_boundary(tmp_path: Path, proof: str) -> None:
    binaries = tmp_path / "bin"
    binaries.mkdir()
    uv = binaries / "uv"
    uv.write_text(f"#!{sys.executable}\nimport json, sys\nprint(json.dumps(sys.argv[1:]))\n")
    uv.chmod(0o755)
    result = subprocess.run(
        ["bash", str(ROOT / "scripts/ci/install-native-proof-dependencies.sh")],
        cwd=tmp_path,
        env={**os.environ, "PATH": f"{binaries}{os.pathsep}{os.environ['PATH']}", "NATIVE_PROOF": proof},
        text=True,
        capture_output=True,
        check=True,
        timeout=10,
    )
    expected = ["sync", "--frozen", "--no-dev", "--no-install-project", "--python", "3.12"]
    if proof == "extensions":
        expected += ["--group", "ci-test"]
    assert json.loads(result.stdout) == expected
