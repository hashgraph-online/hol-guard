"""Warm trusted native caches without serializing unrelated CI work."""

from pathlib import Path

import yaml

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
    assert saver["permissions"] == {"contents": "read"}
    warm = yaml.safe_load((ROOT / ".github/workflows/native-ci-cache-warm.yml").read_text())
    assert saver["env"] == warm["env"]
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
        assert not any("if" in step for step in job["steps"])
    job = saver["jobs"]["pull-request-state"]
    # The machines are the ones that ordinary pull requests build on.
    assert set(job["strategy"]["matrix"]["build"]) == {"linux", "windows", "macos"}
    assert job["runs-on"] == "${{ matrix.build == 'windows' && 'windows-latest' || 'ubuntu-24.04' }}"
    state = next(step for step in job["steps"] if step.get("uses") == "./.github/actions/fast-native-runtime")
    assert state["with"]["save-state"] == "true"
    assert state["with"]["evaluators"] == "${{ matrix.build == 'linux' }}"
    assert state["with"]["darwin"] == "${{ matrix.build == 'macos' }}"
    assert "save-state" not in str(load_ci_workflow())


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
    assert gates["max-parallel"] == 12
    assert len(gates["matrix"]["shard-index"]) == 24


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
