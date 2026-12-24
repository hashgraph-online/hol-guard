"""Pull requests may skip optimizing some test builds; nothing else may."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from scripts import build_native_hol_guard_wheel
from scripts.ci.fast_native_runtime import LOST_SESSION, RETRY, build_command, build_environment
from tests.support.ci_workflow import composite_action_steps, load_ci_workflow

ROOT = Path(__file__).resolve().parents[1]
FLAG = "HOL_GUARD_CI_FAST_NATIVE"
PLATFORM_RUNTIMES = ("macos-native-runtime", "windows-native-runtime")
FAST_JOBS = {
    "native-workspace",
    "native-workspace-runtime",
    "windows-native-tests",
    "native-command-evaluators",
    # Skips no optimization; it only decides whether to build the portable wheel.
    "dashboard-integration-wheel",
    "windows-installed-wheel",
    *PLATFORM_RUNTIMES,
}
ORDINARY_PR = (
    "github.event_name == 'pull_request' && github.base_ref == 'main' && "
    "!startsWith(github.head_ref, 'release-please--')"
)
TRUSTED_MAIN = (
    "(github.event_name == 'push' || github.event_name == 'workflow_dispatch') && github.ref == 'refs/heads/main'"
)


def test_only_ordinary_pull_requests_skip_optimization() -> None:
    workflow = load_ci_workflow()
    assert FLAG not in workflow["env"]
    flags = {name: job["env"][FLAG] for name, job in workflow["jobs"].items() if FLAG in job.get("env", {})}
    assert flags == dict.fromkeys(FAST_JOBS, f"${{{{ {ORDINARY_PR} }}}}")


@pytest.mark.parametrize(
    ("event", "base", "head", "expected"),
    [
        ("pull_request", "main", "feature/ordinary", True),
        ("pull_request", "main", "release-please--branches--main", False),
        ("pull_request", "release/3.0", "fix/ordinary-name", False),
        ("pull_request", "release/3.2", "fix/ordinary-name", False),
        ("pull_request", "release/3.63", "fix/ordinary-name", False),
        ("pull_request", "release/3.2", "release-please--branches--release-3.2", False),
        ("pull_request", "", "feature/ordinary", False),
        ("pull_request", "maintenance", "feature/ordinary", False),
        ("push", "main", "feature/ordinary", False),
        ("push", "release/3.2", "feature/ordinary", False),
        ("schedule", "main", "", False),
        ("workflow_dispatch", "main", "feature/ordinary", False),
    ],
)
def test_fast_paths_require_an_ordinary_main_target(event: str, base: str, head: str, expected: bool) -> None:
    jobs = load_ci_workflow()["jobs"]
    clauses = {
        "github.event_name == 'pull_request'": event == "pull_request",
        "github.base_ref == 'main'": base == "main",
        "!startsWith(github.head_ref, 'release-please--')": not head.startswith("release-please--"),
    }

    def selected(expression: str) -> bool:
        return all(clauses[clause] for clause in expression.split(" && "))

    for name in FAST_JOBS:
        expression = jobs[name]["env"][FLAG].removeprefix("${{ ").removesuffix(" }}")
        assert selected(expression) is expected, name
    runtime = jobs["native-workspace-runtime"]["env"]["HOL_GUARD_CI_BUILD_JOBS"]
    assert selected(runtime.removeprefix("${{ ").removesuffix(" && '4' || '1' }}")) is expected
    runner = jobs["macos-native-runtime"]["runs-on"]
    runner_expression = runner.removeprefix("${{ (").removesuffix(") && 'macos-15-intel' || 'macos-latest' }}")
    assert selected(runner_expression) is expected
    restore = next(
        step
        for step in composite_action_steps("ci-job-rust-workspace")
        if step.get("uses") == "./.github/actions/restore-compiler-state"
    )
    restore_expression = " ".join(restore["if"].split())
    prefix = "inputs.check != 'clippy' && steps.runtime-archive.outputs.cache-hit != 'true' && "
    assert restore_expression.startswith(prefix)
    assert selected(restore_expression.removeprefix(prefix)) is expected


def test_the_shared_linux_runtime_is_always_optimized() -> None:
    # Latency and size tests and the gates' time limits run against this build,
    # so it keeps main's optimization level. An ordinary pull request may start
    # from the compiler state that main saved and split the code into more units.
    actions = (ROOT / ".github" / "actions").glob("*/action.yml")
    readers = {path.parent.name for path in actions if FLAG in path.read_text(encoding="utf-8")}
    assert readers == {
        "ci-job-windows-native-tests",
        "ci-job-native-command-build",
        "ci-job-windows-installed-wheel",
        *(f"ci-job-{name}" for name in PLATFORM_RUNTIMES),
    }
    steps = composite_action_steps("ci-job-native-command-build")
    fast = next(step for step in steps if step.get("uses") == "./.github/actions/fast-native-runtime")
    assert fast["with"]["evaluators"] == "true"
    command = build_command(evaluators=True)
    assert "--release" in command
    assert "--config" not in command
    assert [command[index + 1] for index, value in enumerate(command) if value == "--bin"] == [
        "hol-guard-runtime",
        "guard-command-source",
    ]
    changed = build_environment({}, evaluators=True)
    assert changed == {
        **build_environment({}),
        "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "1024",
        "CARGO_PROFILE_RELEASE_LTO": "off",
    }
    assert not any("OPT_LEVEL" in name or "opt-level" in value for name, value in changed.items())


def test_main_saves_the_state_that_pull_requests_restore() -> None:
    family = "== 'ubuntu-24.04' && 'evaluators' || 'runtime' }}"
    warm = (ROOT / ".github/workflows/native-ci-cache-warm.yml").read_text(encoding="utf-8")
    action = (ROOT / ".github/actions/fast-native-runtime/action.yml").read_text(encoding="utf-8")
    assert warm.count(family) == 1
    assert action.count(family.replace("'ubuntu-24.04'", "'true'")) == 2
    steps = composite_action_steps("fast-native-runtime")
    # On macOS the build tools have a second state.
    restored, saved = (
        [(step["if"], step["with"]) for step in steps if step.get("uses") == f"./.github/actions/{name}-compiler-state"]
        for name in ("restore", "save")
    )
    ((condition, inputs),) = restored
    assert condition == "inputs.save-state != 'true'"
    first = {name: inputs[name] for name in ("family", "directory")}
    second = {name: inputs[f"second-{name}"] for name in first}
    assert saved[0] == (condition.replace("!=", "=="), first)
    assert saved[1][0] == "inputs.save-state == 'true' && runner.os == 'macOS'"
    assert second == {
        name: f"${{{{ runner.os == 'macOS' && '{value}' || '' }}}}" for name, value in saved[1][1].items()
    }
    # The machines are the ones that ordinary pull requests build on.
    assert "runner: [ubuntu-24.04, windows-latest, macos-15-intel]" in warm


def test_each_of_two_states_is_restored_on_its_own() -> None:
    steps = composite_action_steps("restore-compiler-state")
    stream = next(step for step in steps if step.get("id") == "stream")
    assert stream["if"] == "steps.find.outputs.run-id != '' || steps.find.outputs.second-run-id != ''"
    assert not any(step.get("uses", "").startswith("actions/download-artifact@") for step in steps)
    run = stream["run"]
    assert 'compiler_state.py check-pair --directory "$DIRECTORY" --second-directory "$SECOND_DIRECTORY"' in run
    assert 'restore "$SECOND_RUN_ID" "$SECOND_STATE_NAME" "$SECOND_DIRECTORY" &' in run
    assert 'restore "$RUN_ID" "$STATE_NAME" "$DIRECTORY" || first_status=$?' in run
    assert 'wait "$second" || second_status=$?' in run
    assert 'for status in "$first_status" "$second_status"' in run
    assert 'if [ "$status" != 0 ] && [ "$status" != 3 ]; then exit "$status"; fi' in run
    assert 'echo "restored=true"' in run and 'echo "second-restored=true"' in run


def test_pull_requests_build_the_apple_silicon_runtime_with_enough_memory() -> None:
    jobs = load_ci_workflow()["jobs"]
    ordinary = ORDINARY_PR
    assert jobs["macos-native-runtime"]["runs-on"] == f"${{{{ ({ordinary}) && 'macos-15-intel' || 'macos-latest' }}}}"
    # The program is still tested on the machine it is built for.
    assert jobs["macos-skill-identity"]["runs-on"] == jobs["macos-gates"]["runs-on"] == "macos-latest"
    build = next(
        step
        for step in composite_action_steps("fast-native-runtime")
        if step.get("name") == "Build from the saved compiler state"
    )
    assert 'if [ "$RUNNER_OS" = macOS ]; then options+=(--target aarch64-apple-darwin); fi' in build["run"]


@pytest.mark.parametrize(
    ("script", "flags"),
    [("rust_test_compiler.sh", " -C opt-level=0")],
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


def test_only_the_mac_build_repeats_a_crate_that_lost_its_session() -> None:
    assert build_environment({}, target="aarch64-apple-darwin")["RUSTC_WORKSPACE_WRAPPER"] == str(RETRY)
    assert "RUSTC_WORKSPACE_WRAPPER" not in build_environment({})
    assert "RUSTC_WORKSPACE_WRAPPER" not in build_environment({}, evaluators=True)


@pytest.mark.skipif(os.name == "nt", reason="only macOS uses it")
@pytest.mark.parametrize(
    ("losses", "error", "runs", "code"),
    [(0, 0, 1, 0), (2, 0, 3, 0), (0, 1, 1, 1), (1, 1, 2, 1), (9, 0, 5, 1)],
)
def test_a_crate_that_lost_its_session_is_compiled_again(
    tmp_path: Path, losses: int, error: int, runs: int, code: int
) -> None:
    lost = json.dumps({"message": f"{LOST_SESSION} at `dep-graph.part.bin`"})
    log = tmp_path / "runs"
    compiler = tmp_path / "rustc"
    # Cargo's job slots arrive as an open file, which every run has to inherit.
    compiler.write_text(
        f"""#!/bin/sh
echo "$*" >> "{log}"
echo slot > "/dev/fd/$2" || exit 9
if [ "$(wc -l < "{log}")" -le {losses} ]; then
  echo '{lost}' >&2; echo aborting >&2; exit 1
fi
echo metadata >&2
exit {error}
""",
        encoding="utf-8",
    )
    compiler.chmod(0o755)
    reader, writer = os.pipe()
    try:
        result = subprocess.run(
            [sys.executable, str(RETRY), str(compiler), "--slots", str(writer)],
            pass_fds=(writer,),
            capture_output=True,
            text=True,
        )
    finally:
        os.close(reader)
        os.close(writer)
    assert result.returncode == code
    assert log.read_text(encoding="utf-8").splitlines() == [f"--slots {writer}"] * runs
    # Cargo hears of a lost session only if it never ends.
    assert result.stderr == (f"{lost}\naborting\n" if losses == 9 else "metadata\n")
    assert os.access(RETRY, os.X_OK)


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
    assert [step["if"] for step in saves] == [
        "steps.runtime-platform.outputs.sources-reusable == 'true' && "
        f"{miss} && env.{FLAG} != 'true' && {TRUSTED_MAIN}"
    ]
    # A pull request reads the saved compiler state and can never write it.
    assert "save-state" not in fast.get("with", {})
    states = [
        step
        for step in composite_action_steps("fast-native-runtime")
        if step.get("uses") == "./.github/actions/save-compiler-state"
    ]
    assert states and all(step["if"].startswith("inputs.save-state == 'true'") for step in states)


def test_only_an_unoptimized_wheel_may_exceed_the_published_size() -> None:
    steps = composite_action_steps("ci-job-windows-installed-wheel")
    run = next(step["run"] for step in steps if "build_native_hol_guard_wheel.py" in step.get("run", ""))
    before, guarded = run.split(f"if ($env:{FLAG} -eq 'true') {{\n")
    assert before.rstrip().endswith("$wheelBound = @()")
    allowed, after = guarded.split("}", 1)
    assert allowed.strip() == """$wheelBound = @('--max-runtime-bytes', "$(512 * 1024 * 1024)")"""
    assert "--max-runtime-bytes" not in before + after
    assert "build_native_hol_guard_wheel.py @wheelBound" in after


def test_only_an_unpublished_wheel_is_compressed_less(tmp_path: Path) -> None:
    entries = {"package/runtime": b"runtime bytes " * 40_000}
    write = build_native_hol_guard_wheel._write_output_wheel_exclusive
    write(tmp_path / "published.whl", entries, {})
    write(tmp_path / "quick.whl", entries, {}, 1)
    for name in ("published", "quick"):
        with zipfile.ZipFile(tmp_path / f"{name}.whl") as archive:
            assert archive.read("package/runtime") == entries["package/runtime"]
    assert (tmp_path / "published.whl").stat().st_size < (tmp_path / "quick.whl").stat().st_size
    source = Path(build_native_hol_guard_wheel.__file__).read_text(encoding="utf-8")
    assert "9 if max_runtime_bytes <= _MAX_RUNTIME_BYTES else 1)" in source


def test_optimized_runtime_tests_build_one_crate_at_a_time() -> None:
    environment = load_ci_workflow()["jobs"]["native-workspace-runtime"]["env"]
    fast = environment[FLAG].removeprefix("${{ ").removesuffix(" }}")
    assert environment["HOL_GUARD_CI_BUILD_JOBS"] == f"${{{{ {fast} && '4' || '1' }}}}"
