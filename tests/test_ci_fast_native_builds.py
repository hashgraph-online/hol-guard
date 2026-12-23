"""Pull requests may skip optimizing two test builds; nothing else may."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from tests.support.ci_workflow import composite_action_steps, load_ci_workflow

ROOT = Path(__file__).resolve().parents[1]
FLAG = "HOL_GUARD_CI_FAST_NATIVE"
FAST_JOBS = {"native-workspace-runtime", "windows-native-tests"}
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


def test_the_shared_runtime_is_always_optimized() -> None:
    # Latency and size tests run against this build, so it keeps main's
    # optimization level. Ordinary pull requests may only skip the per-crate
    # link-time pass, inside the evaluator action, for the two large crates.
    jobs = load_ci_workflow()["jobs"]
    # The loader expands composite actions, so the evaluator job shows its flag.
    assert {name for name, job in jobs.items() if FLAG in str(job)} == {*FAST_JOBS, "native-command-evaluators"}
    actions = (ROOT / ".github" / "actions").glob("*/action.yml")
    readers = {path.parent.name for path in actions if FLAG in path.read_text(encoding="utf-8")}
    assert readers == {"ci-job-windows-native-tests", "ci-job-native-command-build"}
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
        'RUSTC_BOOTSTRAP=1 "$@" -C lto=off -Z threads=4 && exit 0',
        'exec "$@" -C lto=off',
        'exec sccache "$@"',
    ]


def test_the_fast_compiler_falls_back_to_the_ordinary_one(tmp_path: Path) -> None:
    log = tmp_path / "calls"
    compiler = tmp_path / "rustc"
    compiler.write_text(
        f'#!/bin/sh\necho "$*" >> "{log}"\ncase "$*" in *threads*) exit 101 ;; *broken*) exit 1 ;; esac\n',
        encoding="utf-8",
    )
    compiler.chmod(0o755)
    wrapper = str(ROOT / "scripts/ci/native_evaluator_compiler.sh")
    command = [wrapper, str(compiler), "--crate-name", "guard_command"]
    environment = {"PATH": os.environ["PATH"], FLAG: "true"}
    assert subprocess.run(command, env=environment).returncode == 0
    assert log.read_text(encoding="utf-8").splitlines() == [
        "--crate-name guard_command -C lto=off -Z threads=4",
        "--crate-name guard_command -C lto=off",
    ]
    assert subprocess.run([*command, "broken"], env=environment).returncode == 1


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


def test_optimized_runtime_tests_build_one_crate_at_a_time() -> None:
    environment = load_ci_workflow()["jobs"]["native-workspace-runtime"]["env"]
    fast = environment[FLAG].removeprefix("${{ ").removesuffix(" }}")
    assert environment["CARGO_BUILD_JOBS"] == f"${{{{ {fast} && '4' || '1' }}}}"
