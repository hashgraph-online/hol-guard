"""The macOS runtime build must reuse content-addressed objects."""

from __future__ import annotations

from tests.support.ci_workflow import composite_action_steps, load_ci_workflow, step_index


def test_runtime_builds_run_after_the_compiler_cache_is_routed() -> None:
    steps = composite_action_steps("ci-job-macos-native-runtime")
    routed = step_index(steps, "Route the runtime build through the compiler cache")
    assert step_index(steps, "Install content-addressed compiler cache") < routed
    assert routed < step_index(steps, "Build the macOS native runtime")
    script = steps[routed]["run"]
    assert "RUSTC_WRAPPER=sccache" in script
    assert "SCCACHE_GHA_VERSION=cross-platform-runtime" in script


def test_trusted_main_events_write_the_cross_platform_compiler_cache() -> None:
    steps = composite_action_steps("ci-job-macos-native-runtime")
    step = steps[step_index(steps, "Route the runtime build through the compiler cache")]
    assert step["env"]["SCCACHE_MODE"] == (
        "${{ ((github.event_name == 'push' || github.event_name == 'workflow_dispatch') && "
        "github.ref == 'refs/heads/main') && 'READ_WRITE' || 'READ_ONLY' }}"
    )
    assert "SCCACHE_GHA_RW_MODE=${SCCACHE_MODE}" in step["run"]


def test_runtime_cache_preserves_the_optimized_profile_and_cold_build_allowance() -> None:
    workflow = load_ci_workflow()
    assert "CARGO_PROFILE_RELEASE_OPT_LEVEL" not in workflow["env"]
    # Cold crate-graph builds on this stack measure ~19 min on macOS (PRs read
    # the compiler cache read-only until main seeds new crates), so the macOS
    # allowance is 40: the optimized Mac build still runs on Apple silicon. Windows
    # needs room for integration tests after cold runtime and unit test builds
    # measured at 23 and 20 minutes.
    allowances = {"macos-native-runtime": 40, "windows-native-runtime": 65}
    for name, allowance in allowances.items():
        job = workflow["jobs"][name]
        assert job["timeout-minutes"] == allowance
        assert "CARGO_PROFILE_RELEASE_OPT_LEVEL" not in job.get("env", {})
    assert "CARGO_PROFILE_RELEASE_OPT_LEVEL" not in workflow["jobs"]["native-command-evaluators"].get("env", {})
    assert "macos-native-runtime" in workflow["jobs"]["required"]["needs"]
    assert "windows-native-runtime" in workflow["jobs"]["required"]["needs"]


def test_macos_runtime_cache_requires_all_inputs_and_trusted_main_can_save() -> None:
    steps = composite_action_steps("ci-job-macos-native-runtime")
    restore = next(step for step in steps if step.get("id") == "runtime-cache")
    setup = next(step for step in steps if step.get("uses") == "./.github/actions/setup-rust")
    stage = next(step for step in steps if step.get("name") == "Stage trust bindings the native build embeds")
    platform = next(step for step in steps if step.get("id") == "runtime-platform")
    assert steps.index(stage) < steps.index(restore) < steps.index(setup)
    assert steps.index(platform) < steps.index(restore)
    assert "scripts.ci.native_cache_environment" in platform["run"]
    assert "restore-keys" not in restore["with"]
    for token in (
        "macos-hol-guard-runtime-v4-arm64-",
        "steps.runtime-platform.outputs.compiler-env",
        "env.CARGO_PROFILE_RELEASE_LTO",
        "env.CARGO_PROFILE_RELEASE_CODEGEN_UNITS",
        "steps.runtime-platform.outputs.sources",
    ):
        assert token in restore["with"]["key"]
    assert "python -m scripts.ci.source_ids " in platform["run"]
    for token in (
        "'rust/**'",
        "'contributions/**'",
        "'contracts/**'",
        "'spec/**'",
        "'src/codex_plugin_scanner/guard/contracts/**'",
        "'src/codex_plugin_scanner/guard/schemas/**'",
        "'.github/actions/setup-rust/action.yml'",
        "'.github/actions/ci-job-macos-native-runtime/action.yml'",
        "'.github/actions/fast-native-runtime/action.yml'",
        "'scripts/ci/fast_native_runtime.py'",
        "'scripts/ci/darwin_cross.py'",
        "'scripts/ci/zig-requirements.txt'",
        "'.cargo/**'",
        "'scripts/ci/native_cache_environment.py'",
        "'scripts/refresh_extension_artifacts.py'",
        "'scripts/ci/source_ids.py'",
        "'scripts/ci/source_workers.py'",
    ):
        assert token in platform["run"]
    assert "ci.yml" not in platform["run"]
    miss = "steps.runtime-cache.outputs.cache-hit != 'true'"
    optimized = f"{miss} && env.HOL_GUARD_CI_FAST_NATIVE != 'true'"
    assert setup["if"] == optimized
    for name in (
        "Install content-addressed compiler cache",
        "Route the runtime build through the compiler cache",
        "Build the macOS native runtime",
    ):
        assert next(step for step in steps if step.get("name") == name)["if"] == optimized
    build = next(step for step in steps if step.get("name") == "Build the macOS native runtime")
    assert "--config" not in build["run"]
    save = next(step for step in steps if step.get("name") == "Save the macOS native runtime cache")
    assert save["if"] == (
        "steps.runtime-platform.outputs.sources-reusable == 'true' && "
        f"{optimized} && (github.event_name == 'push' || github.event_name == 'workflow_dispatch') "
        "&& github.ref == 'refs/heads/main'"
    )
    assert save["with"]["key"] == "${{ steps.runtime-cache.outputs.cache-primary-key }}"
    upload = next(step for step in steps if step.get("name") == "Upload the macOS native runtime")
    assert "if" not in upload
    assert upload["with"]["if-no-files-found"] == "error"
    assert restore["with"]["path"] == save["with"]["path"] == upload["with"]["path"].split()[0]
    assert upload["with"]["path"].split()[1:] == [
        "rust/target/release/hol-guard-runtime.bundle.zst",
        "rust/target/release/download-mark-tests.bundle.zst",
        "rust/target/release/folder-read-tests.bundle.zst",
        "rust/target/release/undo-journal-tests.bundle.zst",
    ]
    verify_before = step_index(steps, "Verify native source identity before cache restore")
    verify_build = step_index(steps, "Verify native source identity before optimized build")
    verify_after = step_index(steps, "Verify native source identity before cache save and artifact upload")
    pack = step_index(steps, "Pack what a Mac links")
    assert steps.index(platform) < verify_before < steps.index(restore)
    assert verify_build < steps.index(build) < verify_after < steps.index(save) < steps.index(upload)
    assert pack < verify_after
    assert restore["if"] == "steps.runtime-platform.outputs.sources-reusable == 'true'"
    assert all("--expected-digest" in steps[index]["run"] for index in (verify_before, verify_build, verify_after))
