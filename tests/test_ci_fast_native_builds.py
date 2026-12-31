"""Pull requests may skip optimizing some test builds; nothing else may."""

from __future__ import annotations

import os
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest
import yaml

from scripts import build_native_hol_guard_wheel
from scripts.ci.fast_native_runtime import build_command, build_environment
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
    runner = jobs["macos-native-runtime"]["runs-on"]
    runner_expression = runner.removeprefix("${{ (").removesuffix(") && 'ubuntu-24.04' || 'macos-latest' }}")
    assert selected(runner_expression) is expected
    restore = next(
        step
        for step in composite_action_steps("ci-job-rust-workspace")
        if step.get("uses") == "./.github/actions/restore-compiler-state"
    )
    restore_expression = " ".join(restore["if"].split())
    prefix = "steps.runtime-archive.outputs.cache-hit != 'true' && "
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
    changed = build_environment({})
    assert not any("OPT_LEVEL" in name or "opt-level" in value for name, value in changed.items())


@pytest.mark.parametrize(
    ("evaluators", "darwin", "family", "directory"),
    [
        ("false", "false", "runtime", "rust/target/release"),
        ("true", "false", "evaluators", "rust/target/release"),
        ("false", "true", "macos-runtime", "rust/target/aarch64-apple-darwin/release"),
    ],
)
def test_each_build_has_its_own_compiler_state(
    tmp_path: Path, evaluators: str, darwin: str, family: str, directory: str
) -> None:
    step = next(step for step in composite_action_steps("fast-native-runtime") if step.get("id") == "tools")
    assert step["env"] == {"EVALUATORS": "${{ inputs.evaluators }}", "DARWIN": "${{ inputs.darwin }}"}
    script = step["run"].replace('"$python" scripts/refresh_extension_artifacts.py --trust-only', "")
    output = tmp_path / "output"
    environment = {**os.environ, "EVALUATORS": evaluators, "DARWIN": darwin, "GITHUB_OUTPUT": str(output)}
    subprocess.run(["bash", "-euo", "pipefail", "-c", script], env=environment, check=True)
    chosen = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
    assert (chosen["family"], chosen["directory"]) == (family, directory)


def test_main_saves_the_state_that_pull_requests_restore() -> None:
    steps = composite_action_steps("fast-native-runtime")
    # The macOS runtime's build tools have a second state.
    restored, saved = (
        [(step["if"], step["with"]) for step in steps if step.get("uses") == f"./.github/actions/{name}-compiler-state"]
        for name in ("restore", "save")
    )
    ((condition, inputs),) = restored
    # Main starts from its last state too, unless it is told to start over.
    assert condition == "inputs.from-nothing != 'true'"
    first = {name: inputs[name] for name in ("family", "directory")}
    assert first == {name: f"${{{{ steps.tools.outputs.{name} }}}}" for name in first}
    second = {name: inputs[f"second-{name}"] for name in first}
    assert saved[0] == ("inputs.save-state == 'true'", first)
    assert saved[1][0] == "inputs.save-state == 'true' && inputs.darwin == 'true'"
    assert second == {
        name: f"${{{{ inputs.darwin == 'true' && '{value}' || '' }}}}" for name, value in saved[1][1].items()
    }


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
    assert 'if [ "$DEPENDENCY_CACHE" = true ]; then' in run
    assert 'compiler_state.py dependency-fallback --directory "$1" || return 2' in run
    assert 'if [ "$status" = 4 ]; then' in run
    assert 'if [ "$status" != 3 ]; then return "$status"; fi' in run
    assert stream["env"]["DEPENDENCY_CACHE"] == "${{ inputs.dependency-cache }}"
    action = yaml.safe_load((ROOT / ".github/actions/restore-compiler-state/action.yml").read_text())
    assert action["inputs"]["dependency-cache"]["default"] == "false"
    assert (
        "dependency-cache"
        not in next(
            step
            for step in composite_action_steps("fast-native-runtime")
            if step.get("uses") == "./.github/actions/restore-compiler-state"
        )["with"]
    )
    for caller in ("ci-job-rust-workspace", "ci-job-windows-native-tests"):
        restore = next(
            step
            for step in composite_action_steps(caller)
            if step.get("uses") == "./.github/actions/restore-compiler-state"
        )
        assert restore["with"]["dependency-cache"] == "true"


@pytest.mark.parametrize(
    ("dependency_cache", "failure", "expected", "status"),
    [
        ("true", "download", ["stage", "download", "extract", "dependency-fallback"], 0),
        ("true", "extract", ["stage", "download", "extract", "dependency-fallback"], 0),
        ("false", "download", ["stage", "download", "extract", "discard"], 0),
        ("true", "stage", ["stage", "dependency-fallback"], 0),
        ("false", "stage", ["stage", "discard"], 0),
        ("true", "preflight", ["stage", "download", "extract", "place", "dependency-fallback"], 0),
        ("false", "preflight", ["stage", "download", "extract", "place", "discard"], 0),
        ("true", "rollback", ["stage", "download", "extract", "place", "discard"], 0),
        ("true", "uncertain", ["stage", "download", "extract", "place"], 2),
    ],
)
def test_restore_pipeline_distinguishes_preplacement_from_failed_placement(
    tmp_path: Path, dependency_cache: str, failure: str, expected: list[str], status: int
) -> None:
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("composite action requires bash")
    stream = next(step for step in composite_action_steps("restore-compiler-state") if step.get("id") == "stream")
    # All subprocess routes are local stubs. No artifact service or real compiler runs.
    stub = r"""
python() {
  if [ "$1" = scripts/ci/artifact_download.py ]; then
    echo download >> "$CALLS"
    [ "$FAILURE" != download ]
    return $?
  fi
  echo "$2" >> "$CALLS"
  case "$2" in
    stage)
      if [ "$FAILURE" = stage ]; then return 1; fi
      mkdir -p "$STAGE"
      printf '%s\n' "$STAGE" ;;
    extract)
      cat >/dev/null
      [ "$FAILURE" != extract ] ;;
    place)
      case "$FAILURE" in preflight) return 4 ;; rollback) return 3 ;; uncertain) return 2 ;; esac ;;
    dependency-fallback|discard) return 0 ;;
    *) return 2 ;;
  esac
}
zstd() { cat; }
"""
    calls, output, stage = (tmp_path / n for n in ("calls", "output", "stage"))
    environment = {
        **os.environ,
        "CALLS": calls.as_posix(),
        "FAILURE": failure,
        "STAGE": stage.as_posix(),
        "GITHUB_OUTPUT": output.as_posix(),
        "DIRECTORY": "synthetic-profile",
        "DEPENDENCY_CACHE": dependency_cache,
        "RUN_ID": "1",
        "STATE_NAME": "synthetic-state",
        "SECOND_DIRECTORY": "",
        "SECOND_RUN_ID": "",
        "SECOND_STATE_NAME": "",
    }
    completed = subprocess.run(
        [bash, "-e", "-c", stub + stream["run"]], env=environment, capture_output=True, text=True
    )
    assert completed.returncode == status, completed.stderr
    # Download and extraction are separate pipe children and can log in either order.
    actual = calls.read_text().splitlines()
    if "download" in expected:
        assert sorted(actual[1:3]) == ["download", "extract"]
        actual[1:3] = ["download", "extract"]
    assert actual == expected
    if status == 0:
        assert output.read_text().splitlines() == ["restored=false", "second-restored=false"]
    else:
        assert not output.exists()


def test_pull_requests_compile_the_mac_runtime_on_linux_and_test_it_on_a_mac() -> None:
    jobs = load_ci_workflow()["jobs"]
    ordinary = ORDINARY_PR
    assert jobs["macos-native-runtime"]["runs-on"] == f"${{{{ ({ordinary}) && 'ubuntu-24.04' || 'macos-latest' }}}}"
    # The program is still tested on the machine it is built for.
    assert jobs["macos-skill-identity"]["runs-on"] == jobs["macos-gates"]["runs-on"] == "macos-latest"
    steps = composite_action_steps("ci-job-macos-native-runtime")
    fast = next(step for step in steps if step.get("uses") == "./.github/actions/fast-native-runtime")
    assert fast["with"] == {
        "darwin": "true",
        "source-snapshot": "${{ runner.temp }}/native-runtime-source.json",
        "source-digest": "${{ steps.runtime-platform.outputs.sources }}",
    }
    build = next(
        step
        for step in composite_action_steps("fast-native-runtime")
        if step.get("name") == "Build from the saved compiler state"
    )
    assert build["env"]["DARWIN"] == "${{ inputs.darwin }}"
    assert 'if [ "$DARWIN" = true ]; then options+=(--darwin); fi' in build["run"]


def test_the_downloaded_file_mark_is_tested_on_a_mac_whoever_builds_the_runtime() -> None:
    steps = composite_action_steps("ci-job-macos-native-runtime")
    ordinary = next(step for step in steps if "download_mark" in step.get("run", ""))
    assert ordinary["if"] == f"steps.runtime-cache.outputs.cache-hit != 'true' && env.{FLAG} != 'true'"
    consumer = composite_action_steps("ci-job-macos-skill-identity")
    link = next(step for step in consumer if "darwin_cross.py link" in step.get("run", ""))
    # It runs whenever the runtime did not arrive as a finished program.
    assert "if" not in link
    assert 'if [ -f "$runtime/hol-guard-runtime" ]; then exit 0; fi' in link["run"]
    assert "a_copy_keeps_the_quarantine_mark ... ok" in link["run"]
    names = [step.get("name") for step in consumer]
    assert names.index(link["name"]) < names.index("Expose the CI-built macOS runtime")
    tests = (ROOT / "rust/crates/guard-browser-relay/src/download_mark_tests.rs").read_text(encoding="utf-8")
    assert "fn a_copy_keeps_the_quarantine_mark()" in tests


def test_the_folder_reader_is_tested_on_a_mac_whoever_builds_the_runtime() -> None:
    steps = composite_action_steps("ci-job-macos-native-runtime")
    ordinary = next(step for step in steps if "-p guard-folder-read" in step.get("run", ""))
    assert ordinary["if"] == f"steps.runtime-cache.outputs.cache-hit != 'true' && env.{FLAG} != 'true'"
    consumer = composite_action_steps("ci-job-macos-skill-identity")
    link = next(step for step in consumer if "darwin_cross.py link" in step.get("run", ""))
    assert '"$runtime/folder-read-tests"' in link["run"]
    assert "a_batch_says_what_reading_each_entry_says ... ok" in link["run"]
    tests = (ROOT / "rust/crates/guard-folder-read/src/macos_tests.rs").read_text(encoding="utf-8")
    assert "fn a_batch_says_what_reading_each_entry_says()" in tests


def test_the_undo_journal_is_tested_on_a_mac_whoever_builds_the_runtime() -> None:
    steps = composite_action_steps("ci-job-macos-native-runtime")
    ordinary = next(step for step in steps if "-p guard-undo-journal" in step.get("run", ""))
    assert ordinary["if"] == f"steps.runtime-cache.outputs.cache-hit != 'true' && env.{FLAG} != 'true'"
    consumer = composite_action_steps("ci-job-macos-skill-identity")
    link = next(step for step in consumer if "darwin_cross.py link" in step.get("run", ""))
    assert '"$runtime/undo-journal-tests"' in link["run"]
    assert "a_listing_says_what_a_look_at_each_entry_says ... ok" in link["run"]
    tests = (ROOT / "rust/crates/guard-undo-journal/src/listing_tests.rs").read_text(encoding="utf-8")
    assert "fn a_listing_says_what_a_look_at_each_entry_says()" in tests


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
        f"steps.runtime-platform.outputs.sources-reusable == 'true' && {miss} && env.{FLAG} != 'true' && {TRUSTED_MAIN}"
    ]
    # A pull request reads the saved compiler state and can never write it.
    assert not {"save-state", "from-nothing"} & set(fast.get("with", {}))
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


def test_optimized_runtime_builds_never_compile_the_two_largest_crates_together() -> None:
    environment = load_ci_workflow()["jobs"]["native-workspace-runtime"]["env"]
    assert environment["HOL_GUARD_CI_BUILD_JOBS"] == "4"
    steps = composite_action_steps("ci-job-rust-workspace")
    names = [step.get("name") for step in steps]
    # tests/test_ci_rust_test_compiler.py proves that the compiler wrapper takes turns.
    swap = names.index("Add swap space for the optimized runtime build")
    assert steps[swap]["run"] == "bash scripts/ci/add_build_swap.sh"
    script = (ROOT / "scripts/ci/add_build_swap.sh").read_text(encoding="utf-8")
    assert f'"${{{FLAG}:-false}}" == true' in script
    assert swap < names.index("Archive the complete runtime test build")
