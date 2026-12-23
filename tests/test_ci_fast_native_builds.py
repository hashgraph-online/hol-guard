"""Pull requests may skip optimizing some test builds; nothing else may."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from tests.support.ci_workflow import composite_action_steps, load_ci_workflow

ROOT = Path(__file__).resolve().parents[1]
FLAG = "HOL_GUARD_CI_FAST_NATIVE"
PLATFORM_RUNTIMES = ("macos-native-runtime", "windows-native-runtime")
FAST_JOBS = {"native-workspace-runtime", "windows-native-tests", *PLATFORM_RUNTIMES}
TRUSTED_MAIN = (
    "(github.event_name == 'push' || github.event_name == 'workflow_dispatch') && github.ref == 'refs/heads/main'"
)


def test_only_ordinary_pull_requests_skip_optimization() -> None:
    workflow = load_ci_workflow()
    assert FLAG not in workflow["env"]
    flags = {name: job["env"][FLAG] for name, job in workflow["jobs"].items() if FLAG in job.get("env", {})}
    assert flags == dict.fromkeys(
        FAST_JOBS, "${{ github.event_name == 'pull_request' && !startsWith(github.head_ref, 'release-please--') }}"
    )


def test_the_shared_linux_runtime_is_always_optimized() -> None:
    # Latency and size tests and the gates' time limits run against this build,
    # so it keeps main's optimization flags. Ordinary pull requests may only
    # change how the two large crates are compiled, inside the evaluator action.
    jobs = load_ci_workflow()["jobs"]
    # The loader expands composite actions, so the evaluator job shows its flag.
    assert {name for name, job in jobs.items() if FLAG in str(job)} == {*FAST_JOBS, "native-command-evaluators"}
    actions = (ROOT / ".github" / "actions").glob("*/action.yml")
    readers = {path.parent.name for path in actions if FLAG in path.read_text(encoding="utf-8")}
    assert readers == {
        "ci-job-windows-native-tests",
        "ci-job-native-command-build",
        *(f"ci-job-{name}" for name in PLATFORM_RUNTIMES),
    }
    build = next(
        step
        for step in composite_action_steps("ci-job-native-command-build")
        if step.get("name") == "Build native command evaluators once for pytest shards"
    )
    assert "--release" in build["run"]
    assert not any("OPT_LEVEL" in name for name in build["env"])
    wrapper = (ROOT / "scripts/ci/native_evaluator_compiler.sh").read_text(encoding="utf-8")
    commands = [line.strip() for line in wrapper.splitlines() if not line.lstrip().startswith("#")]
    assert "--crate-name:guard_command|--crate-name:hol_guard_runtime)" in commands
    assert [line for line in commands if '"$@"' in line] == [
        'RUSTC_BOOTSTRAP=1 "$@" -Z threads=4 && exit 0',
        'exec "$@"',
        'exec sccache "$@"',
    ]


@pytest.mark.parametrize(
    ("script", "flags"),
    [("native_evaluator_compiler.sh", ""), ("rust_test_compiler.sh", " -C opt-level=0")],
)
def test_the_fast_compiler_falls_back_to_the_ordinary_one(tmp_path: Path, script: str, flags: str) -> None:
    log = tmp_path / "calls"
    compiler = tmp_path / "rustc"
    compiler.write_text(
        f'#!/bin/sh\necho "$*" >> "{log}"\ncase "$*" in *threads*) exit 101 ;; *broken*) exit 1 ;; esac\n',
        encoding="utf-8",
    )
    compiler.chmod(0o755)
    command = [str(ROOT / "scripts/ci" / script), str(compiler), "--crate-name", "guard_command"]
    environment = {"PATH": os.environ["PATH"], FLAG: "true"}
    assert subprocess.run(command, env=environment).returncode == 0
    assert log.read_text(encoding="utf-8").splitlines() == [
        f"--crate-name guard_command{flags} -Z threads=4",
        f"--crate-name guard_command{flags}",
    ]
    assert subprocess.run([*command, "broken"], env=environment).returncode == 1


def test_pull_requests_and_main_share_the_dependency_cache_key() -> None:
    """rust-cache hashes every CARGO_* value, so a value that differs by event always misses."""
    jobs = load_ci_workflow()["jobs"]
    for name, job in jobs.items():
        for key, value in job.get("env", {}).items():
            assert not (key.startswith(("CARGO_", "RUST")) and "github.event_name" in str(value)), (name, key)
    action = (ROOT / ".github/actions/ci-job-rust-workspace/action.yml").read_text(encoding="utf-8")
    assert action.index("uses: ./.github/actions/setup-rust") < action.index("CARGO_BUILD_JOBS=")


def test_an_unoptimized_build_never_reaches_a_cache() -> None:
    archive = composite_action_steps("ci-job-rust-workspace")
    windows = composite_action_steps("ci-job-windows-native-tests")
    for steps, cache in ((archive, "runtime-archive"), (windows, "executables")):
        saves = [step for step in steps if step.get("uses", "").startswith("actions/cache/save@")]
        assert len(saves) == 1
        condition = f"steps.{cache}.outputs.cache-hit != 'true' && {TRUSTED_MAIN}"
        if cache == "runtime-archive":
            condition = f"inputs.check != 'clippy' && {condition}"
        assert " ".join(saves[0]["if"].split()) == condition


@pytest.mark.parametrize("name", PLATFORM_RUNTIMES)
def test_an_unoptimized_platform_runtime_stays_in_its_own_run(name: str) -> None:
    steps = composite_action_steps(f"ci-job-{name}")
    miss = "steps.runtime-cache.outputs.cache-hit != 'true'"
    fast = next(step for step in steps if step.get("uses") == "./.github/actions/fast-native-runtime")
    build = next(step for step in steps if "cargo build" in step.get("run", ""))
    assert fast["if"] == f"{miss} && env.{FLAG} == 'true'"
    assert build["if"] == f"{miss} && env.{FLAG} != 'true'"
    saves = [step for step in steps if step.get("uses", "").startswith("actions/cache/save@")]
    assert [step["if"] for step in saves] == [f"{miss} && env.{FLAG} != 'true' && {TRUSTED_MAIN}"]
    # A pull request reads the saved compiler state and can never write it.
    assert "save-state" not in fast.get("with", {})
    states = [
        step
        for step in composite_action_steps("fast-native-runtime")
        if step.get("uses", "").startswith("actions/cache/save@")
    ]
    assert len(states) == 1
    for guard in ("inputs.save-state == 'true'", "github.event_name == 'push'", "github.ref == 'refs/heads/main'"):
        assert guard in states[0]["if"]


def test_optimized_runtime_tests_build_one_crate_at_a_time() -> None:
    environment = load_ci_workflow()["jobs"]["native-workspace-runtime"]["env"]
    fast = environment[FLAG].removeprefix("${{ ").removesuffix(" }}")
    assert environment["HOL_GUARD_CI_BUILD_JOBS"] == f"${{{{ {fast} && '4' || '1' }}}}"
