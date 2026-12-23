"""Pull requests may skip optimizing two test builds; nothing else may."""

from __future__ import annotations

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
    # Latency and size tests run against this build, so it must match main's.
    jobs = load_ci_workflow()["jobs"]
    assert {name for name, job in jobs.items() if FLAG in str(job)} == FAST_JOBS
    actions = (ROOT / ".github" / "actions").glob("*/action.yml")
    readers = {path.parent.name for path in actions if FLAG in path.read_text(encoding="utf-8")}
    assert readers == {"ci-job-windows-native-tests"}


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
