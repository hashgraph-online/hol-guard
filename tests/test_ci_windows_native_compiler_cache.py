"""Windows native release and test builds reuse only trusted compiler objects."""

from __future__ import annotations

from scripts.ci.windows_native_tests import SUITES
from tests.support.ci_workflow import composite_action_steps

OPTIMIZED = "env.HOL_GUARD_CI_FAST_NATIVE != 'true'"


def _steps() -> list[dict]:
    return composite_action_steps("ci-job-windows-native-runtime")


def test_windows_runtime_cache_miss_still_builds_the_exact_release_binary() -> None:
    steps = _steps()
    miss = "steps.runtime-cache.outputs.cache-hit != 'true'"
    restore = next(step for step in steps if step.get("id") == "runtime-cache")
    rust = next(step for step in steps if step.get("uses") == "./.github/actions/setup-rust")
    cache = next(step for step in steps if step.get("name") == "Install content-addressed compiler cache")
    build = next(step for step in steps if step.get("name") == "Build the Windows native runtime")
    upload = next(step for step in steps if step.get("name") == "Upload the Windows native runtime")

    assert steps.index(rust) < steps.index(restore) < steps.index(cache) < steps.index(build) < steps.index(upload)
    assert rust["if"] == cache["if"] == OPTIMIZED
    # Installer integrity errors fail closed; only post-install readiness can fall back.
    assert not cache.get("continue-on-error", False)
    assert rust["with"] == {"normalize-toolchains": "true"}
    assert build["if"] == f"{miss} && {OPTIMIZED}"
    assert cache["uses"] == "mozilla-actions/sccache-action@fc920bf0ec8de6ee65d409111f7ec508035751ba"
    assert cache["with"]["version"] == "v0.18.0"
    assert not any(step.get("continue-on-error", False) for step in (cache, build, upload))
    assert (
        "cargo build --manifest-path rust/Cargo.toml --locked --release -p hol-guard-runtime --bin hol-guard-runtime"
    ) in build["run"]
    assert upload["with"]["path"] == "rust/target/release/hol-guard-runtime.exe"
    assert upload["with"]["if-no-files-found"] == "error"


def test_only_trusted_main_pushes_write_windows_compiler_cache() -> None:
    steps = _steps()
    route = next(
        step for step in steps if step.get("name") == "Route Windows native builds and tests through the compiler cache"
    )
    assert route["env"]["SCCACHE_MODE"] == (
        "${{ ((github.event_name == 'push' || github.event_name == 'workflow_dispatch') && "
        "github.ref == 'refs/heads/main') && 'READ_WRITE' || 'READ_ONLY' }}"
    )
    for entry in (
        "RUSTC_WRAPPER=sccache",
        "SCCACHE_GHA_ENABLED=on",
        "SCCACHE_GHA_VERSION=windows-ci-runtime-fast-v1",
        "SCCACHE_GHA_RW_MODE=$($env:SCCACHE_MODE)",
        "SCCACHE_IGNORE_SERVER_IO_ERROR=1",
        "SCCACHE_IDLE_TIMEOUT=0",
    ):
        assert f'"{entry}" >> $env:GITHUB_ENV' in route["run"]

    saved = next(step for step in steps if step.get("uses", "").startswith("actions/cache/save@"))
    assert saved["if"] == (
        "steps.runtime-platform.outputs.sources-reusable == 'true' && "
        f"steps.runtime-cache.outputs.cache-hit != 'true' && {OPTIMIZED} && "
        "(github.event_name == 'push' || github.event_name == 'workflow_dispatch') "
        "&& github.ref == 'refs/heads/main'"
    )
    restore = next(step for step in steps if step.get("id") == "runtime-cache")
    key = restore["with"]["key"]
    assert key.endswith("-${{ steps.runtime-platform.outputs.sources }}")
    assert "env.CARGO_PROFILE_RELEASE_LTO" in key
    assert "env.CARGO_PROFILE_RELEASE_CODEGEN_UNITS" in key


def test_runtime_preserves_the_compiler_cache_on_release_hits_and_misses() -> None:
    steps = _steps()
    rust = next(step for step in steps if step.get("uses") == "./.github/actions/setup-rust")
    cache = next(step for step in steps if step.get("name") == "Install content-addressed compiler cache")
    route = next(
        step for step in steps if step.get("name") == "Route Windows native builds and tests through the compiler cache"
    )
    ready = next(step for step in steps if step.get("name") == "Check Windows native compiler cache readiness")
    assert steps.index(rust) < steps.index(cache) < steps.index(route) < steps.index(ready)
    assert all(step["if"] == OPTIMIZED for step in (rust, cache, route, ready))
    assert not any(step.get("continue-on-error", False) for step in (route, ready))
    assert ready["shell"] == "bash"
    assert 'sccache --zero-stats > "$RUNNER_TEMP/sccache-readiness.log" 2>&1' in ready["run"]
    assert 'echo "RUSTC_WRAPPER=" >> "$GITHUB_ENV"' in ready["run"]
    cargo_steps = [step for step in steps if "cargo " in step.get("run", "")]
    assert cargo_steps
    assert all(steps.index(ready) < steps.index(step) for step in cargo_steps)
    assert all("RUSTC_WRAPPER" not in step.get("env", {}) for step in cargo_steps)
    assert not any("cargo test " in step["run"] for step in cargo_steps)


def test_split_windows_tests_keep_all_calls_and_the_trusted_cache_fallback() -> None:
    steps = composite_action_steps("ci-job-windows-native-tests")
    cache = next(step for step in steps if step.get("name") == "Install content-addressed compiler cache")
    route = next(
        step for step in steps if step.get("name") == "Route Windows native builds and tests through the compiler cache"
    )
    ready = next(step for step in steps if step.get("name") == "Check Windows native compiler cache readiness")
    build = next(step for step in steps if step.get("name") == "Build the Windows native tests")
    run = next(step for step in steps if step.get("name") == "Run the Windows native tests")
    assert steps.index(cache) < steps.index(route) < steps.index(ready) < steps.index(build) < steps.index(run)
    miss = "steps.executables.outputs.cache-hit != 'true'"
    assert build["if"] == miss
    optimized = f"{miss} && env.HOL_GUARD_CI_FAST_NATIVE != 'true'"
    assert cache["if"] == route["if"] == ready["if"] == optimized
    assert not any(step.get("continue-on-error", False) for step in (cache, route, ready, build, run))
    runtime_route = next(step for step in _steps() if step.get("name") == route["name"])
    assert route["env"]["SCCACHE_MODE"] == runtime_route["env"]["SCCACHE_MODE"]
    assert ready["shell"] == "bash"
    assert 'echo "RUSTC_WRAPPER=" >> "$GITHUB_ENV"' in ready["run"]
    assert "RUSTC_WRAPPER" not in build["env"]
    assert "if" not in run
    assert "windows_native_tests.py run" in run["run"]
    hidden_index = next(target for target in SUITES["command"] if target.name == "guard-command-hidden-index")
    assert hidden_index.build == ("-p", "guard-command", "--lib")
    prefix = "pretool::workspace_contained::removal::inner_checkouts::hidden_index_tests::"
    inventory_prefix = "pretool::workspace_contained::removal::inner_checkouts::inventory_limits_tests::"
    removal_prefix = "pretool::workspace_contained::removal::tests::"
    marker_prefix = "pretool::workspace_contained::removal::inner_checkouts::search::tests::"
    assert hidden_index.runs == (
        ("--exact", f"{prefix}malformed_hidden_index_records_and_uncertain_metadata_keep_review"),
        ("--exact", f"{prefix}a_missing_checkout_is_not_a_sparse_omission_but_a_missing_leaf_is"),
        ("--exact", f"{prefix}windows_hidden_paths_reject_drive_unc_and_backslash_spellings"),
        ("--exact", f"{prefix}a_hidden_path_beneath_a_junction_is_not_a_sparse_omission"),
        ("--exact", f"{inventory_prefix}leaf_only_output_at_the_depth_boundary_is_complete"),
        ("--exact", f"{inventory_prefix}entry_limit_is_incomplete_only_when_an_entry_remains"),
        ("--exact", f"{inventory_prefix}exact_checkout_limit_does_not_discard_remaining_ordinary_entries"),
        ("--exact", f"{inventory_prefix}a_metadata_error_is_not_an_empty_inventory_but_a_file_is"),
        ("--exact", f"{removal_prefix}only_missing_metadata_proves_a_removal_target_absent"),
        ("--exact", f"{marker_prefix}marker_identity_distinguishes_missing_and_different_objects"),
        ("--exact", f"{marker_prefix}marker_identity_does_not_follow_a_junction"),
        ("--exact", f"{marker_prefix}marker_leaf_handles_deny_rename_until_released"),
        ("--exact", f"{marker_prefix}case_variant_marker_follows_disk_identity"),
        ("--exact", f"{marker_prefix}distinct_case_variant_directory_is_searched_within_limits"),
    )
    publish = next(target for target in SUITES["runtime"] if target.name == "guard-contained-process")
    windows_process = next(target for target in SUITES["command"] if target.name == "guard-runtime-windows-process")
    file_identity_run = ("--exact", "windows::bound_open::tests::missing_volume_or_file_id_is_not_an_alias_identity")
    assert windows_process.runs[-1:] == (file_identity_run,)
    runtime_target = next(target for target in SUITES["runtime"] if target.name == "hol-guard-runtime")
    attribution_run = (
        "--exact",
        "aibom_scanner_attribution::tests::mcp_config_precedence_relative_finding_and_missing_root",
        "aibom_scanner_attribution::tests::double_slash_root_uses_the_platform_path_grammar",
    )
    assert runtime_target.runs[0] == attribution_run
    original_targets = [
        target
        for targets in SUITES.values()
        for target in targets
        if target is not hidden_index and target is not publish
    ]
    assert (
        sum(
            1
            for target in original_targets
            for arguments in target.runs
            if (target is not windows_process or arguments != file_identity_run)
            and (target is not runtime_target or arguments != attribution_run)
        )
        == 32
    )
    assert sum(len(target.runs) for target in SUITES["command"]) == 30
    assert sum(len(target.runs) for target in SUITES["runtime"]) == 23
    assert sum(len(target.runs) for targets in SUITES.values() for target in targets) == 53
