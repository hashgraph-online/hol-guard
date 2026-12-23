"""Pull requests may skip optimization; main and the release pull request may not."""

from __future__ import annotations

import pytest

from tests.support.ci_workflow import composite_action_steps, load_ci_workflow

FAST = "env.HOL_GUARD_CI_FAST_NATIVE == 'true'"
OPTIMIZED = "env.HOL_GUARD_CI_FAST_NATIVE != 'true'"
TRUSTED_MAIN = (
    "(github.event_name == 'push' || github.event_name == 'workflow_dispatch') && github.ref == 'refs/heads/main'"
)
SUFFIX = " without workspace optimization"
BUILDS = {
    "ci-job-native-command-build": (
        "evaluator-cache",
        "Build native command evaluators once for pytest shards",
        "Build native command evaluators" + SUFFIX,
    ),
    "ci-job-macos-native-runtime": (
        "runtime-cache",
        "Build the macOS native runtime",
        "Build the macOS native runtime" + SUFFIX,
    ),
    "ci-job-windows-native-runtime": (
        "runtime-cache",
        "Build the Windows native runtime",
        "Build the Windows native runtime" + SUFFIX,
    ),
}


def _cargo(step: dict) -> str:
    return next(line.strip() for line in step["run"].splitlines() if line.strip().startswith("cargo build"))


def test_only_ordinary_pull_requests_skip_optimization() -> None:
    assert load_ci_workflow()["env"]["HOL_GUARD_CI_FAST_NATIVE"] == (
        "${{ github.event_name == 'pull_request' && !startsWith(github.head_ref, 'release-please--') }}"
    )


@pytest.mark.parametrize("action", sorted(BUILDS))
def test_each_cache_miss_runs_exactly_one_build(action: str) -> None:
    cache, optimized_name, fast_name = BUILDS[action]
    steps = composite_action_steps(action)
    named = {step["name"]: step for step in steps if "name" in step}
    optimized, fast = named[optimized_name], named[fast_name]
    miss = f"steps.{cache}.outputs.cache-hit != 'true'"
    assert optimized["if"] == f"{miss} && {OPTIMIZED}"
    assert fast["if"] == f"{miss} && {FAST}"

    # Same packages, lock file and profile: only the workspace override differs.
    words = _cargo(fast).split()
    assert words.pop(words.index("--config") + 1) in {'"$RUNNER_TEMP/workspace-opt.toml"', "$optConfig"}
    words.remove("--config")
    assert " ".join(words) == _cargo(optimized)
    assert "workspace_opt_profile.py --opt-level 0" in fast["run"]
    assert "opt" not in _cargo(optimized)
    identity = {name: value for name, value in optimized.get("env", {}).items() if name.startswith("HOL_GUARD_")}
    assert fast.get("env", {}) == identity
    assert not fast.get("continue-on-error", False)


@pytest.mark.parametrize("action", sorted(BUILDS))
def test_an_unoptimized_build_never_reaches_a_cache(action: str) -> None:
    steps = composite_action_steps(action)
    saves = [step for step in steps if step.get("uses", "").startswith("actions/cache/save@")]
    assert len(saves) == 1
    assert saves[0]["if"].endswith(TRUSTED_MAIN)


def test_runtime_archive_optimizes_one_crate_at_a_time() -> None:
    steps = load_ci_workflow()["jobs"]["native-runtime-test-archive"]["steps"]
    build = next(step for step in steps if step.get("name") == "Build the exact runtime test archive")
    assert build["env"]["CARGO_BUILD_JOBS"] == f"${{{{ {FAST} && '4' || '1' }}}}"
