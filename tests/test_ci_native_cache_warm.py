"""Warm trusted native caches without serializing unrelated CI work."""

from pathlib import Path

import yaml

from scripts.ci.compiler_state_refresh import REFRESH
from tests.support.ci_workflow import load_ci_workflow

ROOT = Path(__file__).resolve().parents[1]
SAVER = ROOT / ".github/workflows/pull-request-compiler-state.yml"


def test_warmer_runs_only_on_relevant_main_pushes_and_has_its_own_queue() -> None:
    warm = yaml.safe_load((ROOT / ".github/workflows/native-ci-cache-warm.yml").read_text())
    ci = load_ci_workflow()
    assert set(warm[True]) == {"push"}
    assert warm[True]["push"]["branches"] == ["main"]
    paths = warm[True]["push"]["paths"]
    for source in ("rust/**", "contributions/**", "contracts/**", "spec/**"):
        assert source in paths
    for action in (
        "setup-rust",
        "fast-native-runtime",
        "restore-compiler-state",
        "save-compiler-state",
        "ci-job-native-command-build",
        "ci-job-macos-native-runtime",
        "ci-job-windows-native-runtime",
        "ci-job-windows-native-tests",
    ):
        assert f".github/actions/{action}/**" in paths
    assert ".github/workflows/ci.yml" in paths
    for script in (
        "fast_native_runtime.py",
        "artifact_download.py",
        "compiler_state.py",
        "source_ids.py",
        "source_dates.py",
        "source_workers.py",
        "darwin_cross.py",
        "early_catalog_check.py",
        "zig-requirements.txt",
        "rust_test_state.py",
        "rust_test_selection.py",
        "rust_test_compiler.sh",
    ):
        assert f"scripts/ci/{script}" in paths
    assert warm["permissions"] == {"contents": "read"}
    assert warm["concurrency"]["group"] != ci["concurrency"]["group"]
    assert warm["concurrency"]["cancel-in-progress"] is False
    assert set(warm["jobs"]) == {"linux", "macos", "windows", "windows-tests"}
    assert all("needs" not in job and "secrets" not in job for job in warm["jobs"].values())


def test_every_relevant_push_to_main_saves_compiler_state_for_pull_requests() -> None:
    saver = yaml.safe_load(SAVER.read_text())
    assert set(saver[True]) == {"push"}
    assert saver[True]["push"]["branches"] == ["main"]
    # Each build starts from the last saved state, which it reads as an artifact.
    assert saver["permissions"] == {"contents": "read", "actions": "read"}
    warm = yaml.safe_load((ROOT / ".github/workflows/native-ci-cache-warm.yml").read_text())
    # A rerun starts over, so a state that breaks the build cannot keep breaking it.
    start_over = "${{ github.run_attempt != '1' }}"
    assert saver["env"] == {**warm["env"], REFRESH: "true", "HOL_GUARD_CI_STATE_FROM_NOTHING": start_over}
    # Only main's own builds refresh a state; a pull request never makes one.
    assert REFRESH not in str(load_ci_workflow())
    for source in ("rust/**", "contributions/**", "contracts/**", "spec/**", "tests/fixtures/**"):
        assert source in saver[True]["push"]["paths"]
    # A slow build must not hold back the next state of a quick one, and a build
    # that has started always finishes, so main keeps saving while pushes arrive.
    assert "concurrency" not in saver
    keys = {
        "pull-request-state": "build",
        "pull-request-lint-state": None,
        "pull-request-rust-test-state": "partition",
        "pull-request-windows-test-state": "suite",
    }
    assert set(saver["jobs"]) == set(keys)
    for name, key in keys.items():
        job = saver["jobs"][name]
        assert list(job.get("strategy", {}).get("matrix", {})) == ([key] if key else [])
        assert job["concurrency"] == {
            "group": f"{name}-${{{{ github.ref }}}}" + (f"-${{{{ matrix.{key} }}}}" if key else ""),
            "cancel-in-progress": False,
        }
        assert "needs" not in job and "secrets" not in job and "if" not in job
        conditions = [(step["if"], step["uses"]) for step in job["steps"] if "if" in step]
        restore = ("env.HOL_GUARD_CI_STATE_FROM_NOTHING != 'true'", "./.github/actions/restore-compiler-state")
        assert conditions == ([] if name == "pull-request-state" else [restore])
    job = saver["jobs"]["pull-request-state"]
    # The machines are the ones that ordinary pull requests build on.
    assert set(job["strategy"]["matrix"]["build"]) == {"linux", "windows", "macos"}
    assert job["runs-on"] == "${{ matrix.build == 'windows' && 'windows-latest' || 'ubuntu-24.04' }}"
    state = next(step for step in job["steps"] if step.get("uses") == "./.github/actions/fast-native-runtime")
    assert state["with"]["save-state"] == "true"
    assert state["with"]["from-nothing"] == "${{ env.HOL_GUARD_CI_STATE_FROM_NOTHING }}"
    assert state["with"]["evaluators"] == "${{ matrix.build == 'linux' }}"
    assert state["with"]["darwin"] == "${{ matrix.build == 'macos' }}"
    assert "save-state" not in str(load_ci_workflow())


def test_each_saved_state_starts_from_the_same_build_s_last_state() -> None:
    jobs = yaml.safe_load(SAVER.read_text())["jobs"]
    for name in ("pull-request-lint-state", "pull-request-rust-test-state", "pull-request-windows-test-state"):
        steps = jobs[name]["steps"]
        uses = [step.get("uses", "") for step in steps]
        restore = uses.index("./.github/actions/restore-compiler-state")
        save = uses.index("./.github/actions/save-compiler-state")
        assert steps[restore]["with"] == steps[save]["with"]
        # Nothing may compile before the state is in place.
        assert restore < save and not any("run" in step for step in steps[:restore])


def test_warmer_and_ci_share_builds_profiles_and_per_commit_deduplication() -> None:
    raw_ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    warm = yaml.safe_load((ROOT / ".github/workflows/native-ci-cache-warm.yml").read_text())
    for flag in ("CARGO_PROFILE_RELEASE_LTO", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS"):
        assert warm["env"][flag] == raw_ci["env"][flag]
    assert "CARGO_PROFILE_RELEASE_OPT_LEVEL" not in warm["env"]
    for platform, producer, action in (
        ("linux", "native-command-evaluators", "ci-job-native-command-build"),
        ("macos", "macos-native-runtime", "ci-job-macos-native-runtime"),
        ("windows", "windows-native-runtime", "ci-job-windows-native-runtime"),
    ):
        job, required = warm["jobs"][platform], raw_ci["jobs"][producer]
        if platform == "macos":
            # Ordinary pull requests compile it on Linux; main does not.
            assert job["runs-on"] == "macos-latest"
            assert required["runs-on"].endswith("&& 'ubuntu-24.04' || 'macos-latest' }}")
        else:
            assert job["runs-on"] == required["runs-on"]
        assert job["timeout-minutes"] == required["timeout-minutes"]
        assert job["concurrency"] == {
            "group": f"native-ci-build-${{{{ github.sha }}}}-{platform}",
            "queue": "max",
            "cancel-in-progress": False,
        }
        # Other workflows can build the same SHA; they must not displace a
        # required producer from the single pending slot in the shared group.
        assert required["concurrency"] == {
            "group": "${{ ((github.event_name == 'push' || github.event_name == 'workflow_dispatch') && "
            "github.ref == 'refs/heads/main') "
            f"&& format('native-ci-build-{{0}}-{platform}', github.sha) "
            f"|| format('native-ci-build-run-{{0}}-{platform}', github.run_id) }}}}",
            "queue": "max",
            "cancel-in-progress": False,
        }
        assert f"./.github/actions/{action}" in [step.get("uses") for step in job["steps"]]
        assert f"./.github/actions/{action}" in [step.get("uses") for step in required["steps"]]
        checkout = job["steps"][0]
        assert checkout["uses"].startswith("actions/checkout@")
        assert checkout["with"] == {"persist-credentials": False}
        assert producer in raw_ci["jobs"]["required"]["needs"]
    # Capacity changes must not silently collapse the behavioral matrix.
    assert raw_ci["env"]["CI_PYTEST_COVERAGE_SHARDS"] == "128"
    gates = raw_ci["jobs"]["macos-gates"]["strategy"]
    assert gates["max-parallel"] == 18
    assert len(gates["matrix"]["shard-index"]) == 36


def test_warmer_and_ci_share_the_windows_test_builds() -> None:
    raw_ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    warm = yaml.safe_load((ROOT / ".github/workflows/native-ci-cache-warm.yml").read_text())
    job, required = warm["jobs"]["windows-tests"], raw_ci["jobs"]["windows-native-tests"]
    for field in ("runs-on", "timeout-minutes", "strategy", "steps"):
        assert job[field] == required[field]
    assert job["concurrency"]["group"] == "native-ci-build-${{ github.sha }}-windows-tests-${{ matrix.suite }}"
    assert (
        "format('native-ci-build-{0}-windows-tests-{1}', github.sha, matrix.suite)" in required["concurrency"]["group"]
    )
    assert "tests/fixtures/**" in warm[True]["push"]["paths"]
