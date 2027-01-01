"""The Windows native tests keep every selection and reuse only exact builds."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest
import yaml

from scripts.ci import windows_native_tests as native
from tests.support.ci_workflow import composite_action_steps, load_ci_workflow

ROOT = Path(__file__).resolve().parents[1]
ACTION = "ci-job-windows-native-tests"
JOB = "windows-native-tests"
MISS = "steps.executables.outputs.cache-hit != 'true'"


def _step(name: str) -> dict:
    return next(step for step in composite_action_steps(ACTION) if step.get("name") == name)


def test_every_original_windows_selection_still_runs() -> None:
    selections = {
        suite: [(target.build, arguments) for target in targets for arguments in target.runs]
        for suite, targets in native.SUITES.items()
    }
    runtime = ("-p", "hol-guard-runtime", "--lib")
    contained = ("-p", "guard-contained-process", "--lib")
    publish = "windows::publish::tests::"
    integration = ("-p", "guard-command", "--test", "integration")
    command_unit = ("-p", "guard-command", "--lib")
    hidden_index = "pretool::workspace_contained::removal::inner_checkouts::hidden_index_tests::"
    inventory = "pretool::workspace_contained::removal::inner_checkouts::inventory_limits_tests::"
    removal = "pretool::workspace_contained::removal::tests::"
    marker_search = "pretool::workspace_contained::removal::inner_checkouts::search::tests::"
    journal = "agent_network_local::journal::tests::"
    posture = "hook_watch_posture::tests::"
    vault = "encrypted_secret_store::"
    assert selections == {
        "runtime": [
            (
                runtime,
                (
                    "--exact",
                    "aibom_scanner_attribution::tests::mcp_config_precedence_relative_finding_and_missing_root",
                    "aibom_scanner_attribution::tests::double_slash_root_uses_the_platform_path_grammar",
                ),
            ),
            (runtime, ("directory_trust::hook_workspace_windows_tests", "--nocapture")),
            (
                runtime,
                (
                    "--exact",
                    f"{vault}tests::parallel_secret_initialization_uses_the_same_key",
                    f"{vault}tests::legacy_keystream_fallback",
                    f"{vault}entries::windows_tests::windows_authenticated_vault_read_does_not_create_or_repair_state",
                ),
            ),
            (
                runtime,
                (
                    "--exact",
                    f"{journal}inherited_journal_is_protected_without_replacing_ciphertext",
                    f"{journal}journal_repair_refuses_multiple_links",
                ),
            ),
            (runtime, ("windows_workspace_readiness", "--nocapture")),
            (
                runtime,
                (
                    "--exact",
                    "policy_snapshot_publish::tests::changed_posture_retires_the_sidecar_generation_before_push",
                ),
            ),
            (
                runtime,
                (
                    "--exact",
                    f"{posture}commits_postures_only_for_the_persisted_ack",
                    f"{posture}reads_the_signed_postures_from_an_inherited_windows_sidecar",
                    f"{posture}vault::binds_the_acked_snapshot_to_the_current_vault_key",
                    f"{posture}resident_confirmation::refuses_to_persist_postures_after_resident_replacement",
                ),
            ),
            (
                runtime,
                (
                    "--exact",
                    "hook_removal_sweep::progress::receipt::tests::"
                    "occupied_backup_root_skips_and_acknowledged_finish_retires_only_receipt_data",
                ),
            ),
            (
                runtime,
                (
                    "--exact",
                    "transition_files::tests::tests_output_removal::"
                    "no_follow_inverse_removal_preserves_symlinked_parent_target",
                ),
            ),
            (
                runtime,
                (
                    "--exact",
                    "transition_files::tests::tests_output_removal::"
                    "no_follow_output_restores_declared_mode_and_removal_is_idempotent",
                ),
            ),
            (
                runtime,
                (
                    "browser_relay",
                    "mcp_relay_started_browser",
                    "mcp_relay_browser",
                    "secret_store_platform",
                    "browser_secret",
                ),
            ),
            (runtime, ("windows_box", "--nocapture")),
            (runtime, ("contained_workspace_sink", "codex_hook_bridge::contain", "--nocapture")),
            (runtime, ("windows_readonly::python", "--nocapture")),
            (runtime, ("claude_hook_fail_closed", "--nocapture")),
            (runtime, ("codex_hook_fail_closed", "--nocapture")),
            (runtime, ("hook_env_stamp", "--nocapture")),
            (runtime, ("codex_hook_bridge_direct", "--nocapture")),
            (runtime, ("package_context_build_op", "context_digest::windows_tests", "--nocapture")),
            (contained, ("--exact", f"{publish}a_missing_protected_output_root_is_not_created_even_when_empty")),
            (contained, ("--exact", f"{publish}a_protected_ancestor_of_an_output_root_is_not_created")),
            (contained, ("--exact", f"{publish}an_existing_protected_output_root_can_keep_ordinary_children")),
            (contained, ("--exact", f"{publish}a_protected_output_root_removed_after_the_survey_is_not_recreated")),
            (contained, ("--exact", f"{publish}protected_output_root_stays_bound_until_apply_finishes")),
        ],
        "command": [
            (integration, ("pretool_windows_compound_shapes", "--nocapture")),
            (integration, ("pretool_python_heredoc_workspace_path", "--nocapture")),
            (integration, ("browser_launch_gate_rows", "portable_command_source_fixtures")),
            (integration, ("pretool_windows_container_probe", "--nocapture")),
            (integration, ("pretool_windows_user_python_base", "--nocapture")),
            (integration, ("pretool_windows_contained_entry", "--nocapture")),
            (integration, ("pretool_cd_into", "--nocapture")),
            (integration, ("box_layer_paths", "--nocapture")),
            (integration, ("package_context_windows", "--nocapture")),
            (
                command_unit,
                ("--exact", f"{hidden_index}malformed_hidden_index_records_and_uncertain_metadata_keep_review"),
            ),
            (
                command_unit,
                ("--exact", f"{hidden_index}a_missing_checkout_is_not_a_sparse_omission_but_a_missing_leaf_is"),
            ),
            (
                command_unit,
                ("--exact", f"{hidden_index}windows_hidden_paths_reject_drive_unc_and_backslash_spellings"),
            ),
            (
                command_unit,
                ("--exact", f"{hidden_index}a_hidden_path_beneath_a_junction_is_not_a_sparse_omission"),
            ),
            (
                command_unit,
                ("--exact", f"{inventory}leaf_only_output_at_the_depth_boundary_is_complete"),
            ),
            (
                command_unit,
                ("--exact", f"{inventory}entry_limit_is_incomplete_only_when_an_entry_remains"),
            ),
            (
                command_unit,
                ("--exact", f"{inventory}exact_checkout_limit_does_not_discard_remaining_ordinary_entries"),
            ),
            (
                command_unit,
                ("--exact", f"{inventory}a_metadata_error_is_not_an_empty_inventory_but_a_file_is"),
            ),
            (
                command_unit,
                ("--exact", f"{removal}only_missing_metadata_proves_a_removal_target_absent"),
            ),
            (
                command_unit,
                ("--exact", f"{marker_search}marker_identity_distinguishes_missing_and_different_objects"),
            ),
            (
                command_unit,
                ("--exact", f"{marker_search}marker_identity_does_not_follow_a_junction"),
            ),
            (
                command_unit,
                ("--exact", f"{marker_search}marker_leaf_handles_deny_rename_until_released"),
            ),
            (
                command_unit,
                ("--exact", f"{marker_search}case_variant_marker_follows_disk_identity"),
            ),
            (
                command_unit,
                ("--exact", f"{marker_search}distinct_case_variant_directory_is_searched_within_limits"),
            ),
            (("-p", "guard-runtime-windows-process", "--lib"), ("restricted_output_launch", "--nocapture")),
            (("-p", "guard-runtime-windows-process", "--lib"), ("private_desktop", "--nocapture")),
            (("-p", "guard-runtime-windows-process", "--lib"), ("created_directory",)),
            (
                ("-p", "guard-runtime-windows-process", "--lib"),
                ("--exact", "windows::bound_open::tests::missing_volume_or_file_id_is_not_an_alias_identity"),
            ),
            (("-p", "guard-undo-journal", "--lib"), ("write_ahead", "--nocapture")),
            (
                ("-p", "guard-contained-process", "--lib"),
                ("box_layer", "publish", "withheld_left", "time_limit", "--nocapture"),
            ),
            (("-p", "guard-browser-relay", "--lib"), ()),
        ],
    }


def test_each_suite_runs_on_windows_and_is_required() -> None:
    raw = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    job = raw["jobs"][JOB]
    assert job["runs-on"] == "windows-latest"
    assert job["needs"] == ["plan"]
    assert job["strategy"] == {"fail-fast": False, "matrix": {"suite": list(native.SUITES)}}
    assert "continue-on-error" not in job
    assert job["steps"][-1] == {
        "uses": f"./.github/actions/{ACTION}",
        "with": {"suite": "${{ matrix.suite }}"},
    }
    assert JOB in load_ci_workflow()["jobs"]["required"]["needs"]


def test_a_cache_hit_skips_only_the_build() -> None:
    steps = composite_action_steps(ACTION)
    assert not any(step.get("continue-on-error", False) for step in steps)
    names = [step.get("name") for step in steps]
    order = [
        "Stage trust bindings the native tests embed",
        "Identify the Windows test build",
        "Restore the exact Windows test executables",
        "Build the Windows native tests",
        "Run the Windows native tests",
        "Save the Windows test executables",
    ]
    assert [name for name in names if name in order] == order
    assert _step("Build the Windows native tests")["if"] == MISS
    run = _step("Run the Windows native tests")
    assert "if" not in run
    assert "$PSNativeCommandUseErrorActionPreference = $true" in run["run"]


def test_only_trusted_main_runs_save_executables_and_they_are_optimized() -> None:
    restore = _step("Restore the exact Windows test executables")
    save = _step("Save the Windows test executables")
    assert "restore-keys" not in restore["with"]
    for part in (
        "inputs.suite",
        "runner.arch",
        "steps.identity.outputs.image",
        "steps.identity.outputs.compiler-env",
        "steps.identity.outputs.inputs",
        "env.CARGO_PROFILE_RELEASE_LTO",
        "env.CARGO_PROFILE_RELEASE_CODEGEN_UNITS",
        "'scripts/ci/windows_native_tests.py'",
        "'scripts/ci/windows_native_test_suites.py'",
        "'scripts/ci/rust_test_archive_inputs.py'",
        "'scripts/ci/native_cache_environment.py'",
        f"'.github/actions/{ACTION}/action.yml'",
    ):
        assert part in restore["with"]["key"]
    assert save["if"] == (
        f"{MISS} && (github.event_name == 'push' || github.event_name == 'workflow_dispatch') "
        "&& github.ref == 'refs/heads/main'"
    )
    assert save["with"]["key"] == "${{ steps.executables.outputs.cache-primary-key }}"
    # A pull request build is unoptimized, and never reaches the cache.
    build = _step("Build the Windows native tests")
    assert "if ($env:HOL_GUARD_CI_FAST_NATIVE -eq 'true')" in build["run"]
    assert "RUSTC_WRAPPER" not in build["env"]
    route = _step("Route Windows native builds and tests through the compiler cache")
    ready = _step("Check Windows native compiler cache readiness")
    assert route["if"] == ready["if"] == f"{MISS} && env.HOL_GUARD_CI_FAST_NATIVE != 'true'"
    assert "'READ_WRITE' || 'READ_ONLY'" in route["env"]["SCCACHE_MODE"]
    assert '"SCCACHE_IDLE_TIMEOUT=0" >> $env:GITHUB_ENV' in route["run"]
    assert 'echo "RUSTC_WRAPPER=" >> "$GITHUB_ENV"' in ready["run"]


def test_build_uses_the_locked_release_profile() -> None:
    for targets in native.SUITES.values():
        for target in targets:
            command = native.cargo_command(target, ["opt.toml"])
            assert command[:4] == ["cargo", "test", "--config", "opt.toml"]
            assert {"--locked", "--release", "--no-run", *target.build} <= set(command)
            assert "--config" not in native.cargo_command(target, [])


def test_built_executable_needs_exactly_one_test_binary(tmp_path: Path) -> None:
    def artifact(executable: str | None, test: bool) -> str:
        return json.dumps(
            {
                "reason": "compiler-artifact",
                "executable": executable,
                "manifest_path": str(tmp_path / "crate/Cargo.toml"),
                "profile": {"test": test},
            }
        )

    lines = ["   Compiling crate", artifact(None, False), artifact("helper.exe", False), artifact("tests.exe", True)]
    assert native.built_executable("\n".join(lines)) == (Path("tests.exe"), tmp_path / "crate")
    with pytest.raises(ValueError, match="reported 0"):
        native.built_executable(lines[1])
    with pytest.raises(ValueError, match="reported 2"):
        native.built_executable("\n".join([*lines, artifact("other.exe", True)]))


@pytest.mark.skipif(os.name == "nt", reason="uses a script as the stand-in test executable")
@pytest.mark.parametrize(
    ("body", "failures"),
    [
        ("print('test result: ok. 2 passed; 0 failed')", 0),
        ("print('test result: ok. 0 passed; 0 failed')", 1),
        ("pass", 1),
        ("print('test result: ok. 2 passed; 0 failed'); raise SystemExit(101)", 1),
    ],
)
def test_run_fails_on_a_failed_or_empty_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str, failures: int
) -> None:
    package = tmp_path / "rust/crates/sample"
    package.mkdir(parents=True)
    directory = tmp_path / "kept"
    directory.mkdir()
    executable = directory / "sample"
    checks = f"import os; assert os.getcwd() == os.environ['CARGO_MANIFEST_DIR'] == {str(package.resolve())!r}"
    executable.write_text(f"#!{sys.executable}\n{checks}\n{body}\n", encoding="utf-8")
    executable.chmod(0o755)
    manifest = {"sample": {"executable": "sample", "package": "rust/crates/sample"}}
    (directory / native.MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(native, "ROOT", tmp_path.resolve())
    monkeypatch.setattr(native, "SUITES", {"runtime": (native.Target("sample", (), (("one",),)),)})
    assert native.run("runtime", directory) == failures
    assert (tmp_path / "rust/target/tmp").is_dir()
