"""Required consumers publish exact compilation archives after successful main tests."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

from tests.support.ci_workflow import expand_ci_job_actions

ROOT = Path(__file__).resolve().parents[1]
PARTITION = (
    "startsWith(matrix.check, 'test-command-') && 'command' || (matrix.check == 'test-core' && 'core' || 'runtime')"
)

COMMAND_SHARDS = 2
COMMAND_PROGRAM_SHARDS = 2
RUNTIME_SHARDS = 6


def workflow(name):
    return expand_ci_job_actions(yaml.safe_load((ROOT / ".github/workflows" / name).read_text()))


def named(steps, name):
    return next(step for step in steps if step.get("name") == name)


def test_required_consumers_are_the_only_test_archive_producers():
    workflows = ROOT / ".github/workflows"
    assert not (workflows / "rust-test-cache-warm.yml").exists()
    producers = {
        path.name
        for path in workflows.glob("*.yml")
        if "scripts/ci/archive_rust_tests.sh" in path.read_text()
        or "uses: ./.github/actions/ci-job-rust-workspace" in path.read_text()
    }
    assert producers == {"ci.yml"}
    ci = workflow("ci.yml")
    trigger = ci.get("on", ci.get(True))
    # Main consumers run on every push, rather than a warmer's source path filter.
    assert "main" in trigger["push"]["branches"]
    assert "paths" not in trigger["push"] and "paths-ignore" not in trigger["push"]
    assert "native-runtime-test-archive" not in ci["jobs"]
    assert ci["jobs"]["native-workspace"]["if"] == ci["jobs"]["native-workspace-runtime"]["if"]
    # Preserve active main work and coalesce obsolete pending source revisions.
    assert ci["concurrency"] == {
        "group": "ci-${{ github.workflow }}-${{ github.event_name == 'workflow_dispatch' && "
        "format('dispatch-{0}', github.ref) || (github.event.pull_request.number || github.ref) }}",
        "cancel-in-progress": "${{ github.event_name == 'pull_request' }}",
    }


def test_main_test_locks_follow_archive_families_and_leave_other_runs_independent():
    jobs = workflow("ci.yml")["jobs"]
    ci = jobs["native-workspace"]
    runtime = jobs["native-workspace-runtime"]
    assert ci["strategy"]["matrix"]["check"] == [
        "clippy",
        "test-core",
        *(f"test-command-{shard}" for shard in range(1, COMMAND_SHARDS + 1)),
        *(f"test-command-programs-{shard}" for shard in range(1, COMMAND_PROGRAM_SHARDS + 1)),
    ]
    assert runtime["strategy"]["matrix"]["check"] == [
        *(f"test-runtime-{shard}" for shard in range(1, RUNTIME_SHARDS + 1)),
        "test-runtime-programs",
    ]
    assert ci["needs"] == ["plan"]
    # A runtime shard never waits for another job to build its tests.
    assert runtime["needs"] == ["plan"]
    assert runtime["steps"] == ci["steps"]
    assert runtime["name"] == ci["name"]
    assert runtime["if"] == ci["if"]
    assert runtime["concurrency"]["queue"] == ci["concurrency"]["queue"]
    assert runtime["concurrency"]["cancel-in-progress"] == ci["concurrency"]["cancel-in-progress"]
    assert runtime["concurrency"]["group"] == (
        "${{ (github.event_name == 'push' || github.event_name == 'workflow_dispatch') && "
        "github.ref == 'refs/heads/main' && format('trusted-rust-tests-{0}-runtime', github.sha) || "
        "format('rust-workspace-{0}-{1}-{2}', github.run_id, github.run_attempt, matrix.check) }}"
    )
    # Main and the Release Please pull request optimize one crate at a time.
    assert runtime["timeout-minutes"] >= 40
    assert runtime["runs-on"] == ci["runs-on"]
    assert "max-parallel" not in ci["strategy"] and "max-parallel" not in runtime["strategy"]
    assert {"native-workspace", "native-workspace-runtime"} <= set(jobs["required"]["needs"])
    assert runtime["strategy"]["fail-fast"] is False
    assert ci["strategy"]["fail-fast"] is False
    assert ci["concurrency"]["queue"] == "max"
    assert ci["concurrency"]["cancel-in-progress"] is False
    group = ci["concurrency"]["group"]
    assert (
        "(github.event_name == 'push' || github.event_name == 'workflow_dispatch') && "
        "github.ref == 'refs/heads/main' && matrix.check != 'clippy' &&" in group
    )
    # The same selector binds lock identity and the exact archive family. Shards
    # of one package share it, while distinct source SHAs remain independent.
    assert f"format('trusted-rust-tests-{{0}}-{{1}}', github.sha, {PARTITION})" in group
    restore = named(ci["steps"], "Restore exact runtime test executables")
    assert restore["with"]["partition"] == "${{ " + PARTITION + " }}"
    assert "|| format('rust-workspace-{0}-{1}-{2}', github.run_id, github.run_attempt, matrix.check)" in group
    validate = named(ci["steps"], "Validate the locked Rust workspace")["run"]
    # tests/test_ci_rust_test_selection.py proves that the matrix starts exactly
    # the checks this script knows, and that together they run every test once.
    assert 'rust_test_selection.py --check "$CARGO_CHECK" "${archived[@]}")"' in validate
    # Every runtime shard fails, instead of passing early, when its sandbox is missing.
    assert 'if [[ "$CARGO_CHECK" == test-runtime-* ]]; then export GUARD_REQUIRE_BOX=1; fi' in validate
    assert "--test-threads 4 --retries 0 --no-fail-fast" in validate
    assert "--workspace-remap" in validate and "--profile ci" in validate


def test_workspace_composite_preserves_every_existing_step_and_shell():
    raw = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    action_path = "./.github/actions/ci-job-rust-workspace"
    callers = {
        name
        for name, job in raw["jobs"].items()
        if any(step.get("uses") == action_path for step in job.get("steps", []))
    }
    assert callers == {"native-workspace", "native-workspace-runtime"}
    for name in callers:
        checkout, again, invocation = raw["jobs"][name]["steps"]
        for step in (checkout, again):
            assert step["uses"].startswith("actions/checkout@")
            assert step["with"] == {"persist-credentials": False}
        assert invocation == {"uses": action_path, "with": {"check": "${{ matrix.check }}"}}

    action = yaml.safe_load((ROOT / action_path[2:] / "action.yml").read_text())
    assert action["runs"]["using"] == "composite"
    assert set(action["inputs"]) == {"check"} and action["inputs"]["check"]["required"] is True
    expanded = expand_ci_job_actions(raw)["jobs"]
    for name in callers:
        # Composite shell syntax requires an explicit shell. The previous
        # Ubuntu default was bash -e, not the pipefail variant of explicit bash.
        steps = expanded[name]["steps"]
        for step in steps:
            if "run" in step:
                assert step.pop("shell") == "bash -e {0}"
            else:
                assert "shell" not in step
        # The source-cache guard is the one reviewed change to this recipe.
        # Require the entire new condition before restoring its prior form
        # for the full historical recipe pin below. No other step or shell
        # can be changed by this normalization.
        restore = named(steps, "Restore main's compiler state for this check")
        before_target = "steps.runtime-archive.outputs.cache-hit != 'true' && github.event_name == 'pull_request' && "
        release_head = "!startsWith(github.head_ref, 'release-please--')"
        assert restore["if"] == before_target + "github.base_ref == 'main' && " + release_head
        restore["if"] = before_target + release_head
        assert restore["with"].pop("dependency-cache") == "true"
        # A checkout gives up on a slow download, and a last one waits for it.
        # tests/test_ci_checkout_history.py holds the limits.
        again = steps.pop(1)
        assert again.pop("name") == "Check out again, however slow the download"
        assert again.pop("if") == "steps.checkout.outcome == 'failure'"
        assert steps[0].pop("id") == "checkout"
        assert steps[0].pop("continue-on-error") is True
        assert steps[0].pop("env") != again.pop("env")
        assert steps[0] == again
        # Exact matrix recipe, after input substitution.
        # A real change to the test recipe must update this reviewed contract.
        assert hashlib.sha256(json.dumps(steps, sort_keys=True).encode()).hexdigest() == (
            "789e56fd65653ca211d1732a88da86afab94d36c8c3e2881a1a6511ace66a6df"
        )


def test_consumers_keep_the_checked_profile_and_main_only_compiler_cache_writes():
    ci = workflow("ci.yml")
    steps = ci["jobs"]["native-workspace"]["steps"]
    assert ci["env"]["CARGO_PROFILE_RELEASE_LTO"] == "false"
    assert ci["env"]["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"] == "16"
    profile = named(steps, "Configure the checked test profile")
    assert profile["if"] == "matrix.check != 'clippy'"
    for setting in (
        "CARGO_PROFILE_TEST_OPT_LEVEL=1",
        "CARGO_PROFILE_TEST_DEBUG_ASSERTIONS=true",
        "CARGO_PROFILE_TEST_OVERFLOW_CHECKS=true",
        "CARGO_PROFILE_TEST_DEBUG=line-tables-only",
    ):
        assert setting in profile["run"]
    setup = next(step for step in steps if step.get("uses") == "./.github/actions/setup-rust")
    assert setup["with"]["cache-key"] == (
        "ci-workspace-${{ startsWith(matrix.check, 'test-runtime-') && 'runtime' || "
        "(startsWith(matrix.check, 'test-command-') && 'test-command' || matrix.check) }}"
    )
    assert setup["with"]["normalize-toolchains"] == "true"
    install = named(steps, "Install content-addressed compiler cache")
    assert install["with"] == {"version": "v0.18.0"}
    route = named(steps, "Route workspace crates through the compiler cache")
    expected_mode = (
        "${{ (github.ref == 'refs/heads/main' && "
        "(github.event_name == 'push' || github.event_name == 'workflow_dispatch')) && "
        "'READ_WRITE' || 'READ_ONLY' }}"
    )
    assert route["env"] == {"CARGO_CHECK": "${{ matrix.check }}", "SCCACHE_MODE": expected_mode}
    assert "SCCACHE_GHA_VERSION=ci-workspace-test" in route["run"]
    assert "RUSTC_WORKSPACE_WRAPPER=$wrapper" in route["run"]
    for name in (
        "Install content-addressed compiler cache",
        "Route workspace crates through the compiler cache",
        "Check compiler cache readiness",
        "Provision the Linux test linker",
    ):
        assert "matrix.check != 'clippy'" in named(steps, name)["if"]
        assert "steps.runtime-archive.outputs.cache-hit != 'true'" in named(steps, name)["if"]
        # A runtime shard builds its own tests, so it needs the same compiler setup.
        assert "test-runtime-" not in named(steps, name)["if"]
    assert named(steps, "Provision the Linux test linker")["run"] == "bash scripts/ci/setup_test_linker.sh"


def test_any_shard_can_publish_only_a_successful_main_push_miss():
    steps = workflow("ci.yml")["jobs"]["native-workspace-runtime"]["steps"]
    archive = named(steps, "Archive the complete runtime test build")
    validate = named(steps, "Validate the locked Rust workspace")
    save = named(steps, "Save successful runtime test compilation")
    guard = (
        "matrix.check != 'clippy' && steps.runtime-archive.outputs.cache-hit != 'true' && "
        "(github.event_name == 'push' || github.event_name == 'workflow_dispatch') && github.ref == 'refs/heads/main'"
    )
    # Implicit success() must remain. A failed build or test cannot save, and
    # pull requests remain read-only for shared caches.
    assert " ".join(archive["if"].split()) == guard
    assert " ".join(save["if"].split()) == guard
    assert save.get("continue-on-error", False) is False
    assert steps.index(archive) < steps.index(validate) < steps.index(save)
    assert archive["run"] == 'bash scripts/ci/archive_rust_tests.sh "$CARGO_CHECK"'
    assert archive["env"]["CARGO_CHECK"] == "${{ matrix.check }}"
    assert save["with"] == {
        "path": "${{ runner.temp }}/runtime-test-archive.tar.zst",
        "key": "${{ steps.runtime-archive.outputs.cache-primary-key }}",
    }


@pytest.fixture
def recipe(tmp_path):
    binaries = tmp_path / "bin"
    binaries.mkdir()
    for name, source in {
        "python3": '#!/bin/bash\n[[ "$*" == scripts/ci/install_nextest.py ]] || exit 90\nprintf "%s\\n" "$FAKE_BIN"\n',
        "cargo": (
            '#!/bin/bash\nprintf "%s\\n" "$@" > "$ARGS"\n'
            '[[ "${CARGO_STATUS:-0}" == 0 ]] || exit "$CARGO_STATUS"\n'
            'printf new > "$RUNNER_TEMP/runtime-test-archive.tar.zst"\n'
        ),
    }.items():
        path = binaries / name
        path.write_text(source)
        path.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{binaries}:{os.environ['PATH']}",
        "FAKE_BIN": str(binaries),
        "RUNNER_TEMP": str(tmp_path),
        "ARGS": str(tmp_path / "args"),
    }

    def run(part, **extra):
        return subprocess.run(
            ["bash", str(ROOT / "scripts/ci/archive_rust_tests.sh"), part],
            env={**env, **extra},
            capture_output=True,
            text=True,
            check=False,
        )

    return tmp_path, run


@pytest.mark.parametrize(
    "part,selection",
    [
        (part, selection)
        for aliases, selection in (
            (("core", "test-core"), ["--workspace", "--exclude", "guard-command", "--exclude", "hol-guard-runtime"]),
            (
                (
                    "command",
                    *(f"test-command-{shard}" for shard in range(1, COMMAND_SHARDS + 1)),
                    *(f"test-command-programs-{shard}" for shard in range(1, COMMAND_PROGRAM_SHARDS + 1)),
                ),
                ["--package", "guard-command"],
            ),
            (
                (
                    "runtime",
                    *(f"test-runtime-{shard}" for shard in range(1, RUNTIME_SHARDS + 1)),
                    "test-runtime-programs",
                ),
                ["--package", "hol-guard-runtime"],
            ),
        )
        for part in aliases
    ],
)
def test_archive_recipe_builds_all_selected_targets_and_replaces_only_its_staging_file(recipe, part, selection):
    temporary, run = recipe
    archive = temporary / "runtime-test-archive.tar.zst"
    archive.write_text("previous partition")
    unrelated = temporary / "keep"
    unrelated.write_text("keep")
    assert run(part).returncode == 0
    assert (temporary / "args").read_text().splitlines() == [
        "nextest",
        "archive",
        "--manifest-path",
        "rust/Cargo.toml",
        "--locked",
        *selection,
        "--all-targets",
        "--archive-file",
        str(archive),
        "--zstd-level",
        "1",
        "--timings",
    ]
    assert archive.read_text() == "new" and unrelated.read_text() == "keep"


@pytest.mark.parametrize(
    "part", ["clippy", "unknown", "test-command", "test-command-3", "test-command-programs-3", "test-runtime-7"]
)
def test_archive_recipe_rejects_unsupported_selections_before_running_tools(recipe, part):
    temporary, run = recipe
    assert run(part).returncode == 64
    assert not (temporary / "args").exists()


def test_archive_recipe_fails_closed_for_symlinks_and_failed_compilation(recipe):
    temporary, run = recipe
    archive = temporary / "runtime-test-archive.tar.zst"
    target = temporary / "keep"
    target.write_text("keep")
    archive.symlink_to(target)
    assert run("core").returncode == 64
    assert target.read_text() == "keep" and not (temporary / "args").exists()
    archive.unlink()
    assert run("core", CARGO_STATUS="23").returncode == 23
    assert not archive.exists()
