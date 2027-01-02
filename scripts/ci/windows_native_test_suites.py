"""The Windows native test selections.

This list lives apart from `windows_native_tests.py` because that file names the
compiler state pull requests build from. Choosing another test to run changes no
compiler setting, so it must not throw that state away.
"""

from __future__ import annotations

from typing import NamedTuple


class Target(NamedTuple):
    """One test executable, and the arguments of each time it runs."""

    name: str
    build: tuple[str, ...]
    runs: tuple[tuple[str, ...], ...]


SUITES: dict[str, tuple[Target, ...]] = {
    "runtime": (
        Target(
            "hol-guard-runtime",
            ("-p", "hol-guard-runtime", "--lib"),
            (
                # Inventory attribution uses the host path separators and grammar.
                (
                    "--exact",
                    "aibom_scanner_attribution::tests::mcp_config_precedence_relative_finding_and_missing_root",
                    "aibom_scanner_attribution::tests::double_slash_root_uses_the_platform_path_grammar",
                ),
                # Hook-workspace ownership boundaries.
                ("directory_trust::hook_workspace_windows_tests", "--nocapture"),
                # Encrypted secret initialization and reads.
                (
                    "--exact",
                    "encrypted_secret_store::tests::parallel_secret_initialization_uses_the_same_key",
                    "encrypted_secret_store::tests::legacy_keystream_fallback",
                    "encrypted_secret_store::entries::windows_tests::"
                    "windows_authenticated_vault_read_does_not_create_or_repair_state",
                ),
                (
                    "--exact",
                    "agent_network_local::journal::tests::inherited_journal_is_protected_without_replacing_ciphertext",
                    "agent_network_local::journal::tests::journal_repair_refuses_multiple_links",
                ),
                # Workspace publication readiness.
                ("windows_workspace_readiness", "--nocapture"),
                (
                    "--exact",
                    "policy_snapshot_publish::tests::changed_posture_retires_the_sidecar_generation_before_push",
                ),
                # Hook posture sidecar upgrade.
                (
                    "--exact",
                    "hook_watch_posture::tests::commits_postures_only_for_the_persisted_ack",
                    "hook_watch_posture::tests::reads_the_signed_postures_from_an_inherited_windows_sidecar",
                    "hook_watch_posture::tests::vault::binds_the_acked_snapshot_to_the_current_vault_key",
                    "hook_watch_posture::tests::resident_confirmation::"
                    "refuses_to_persist_postures_after_resident_replacement",
                ),
                # Hook removal progress recovery.
                (
                    "--exact",
                    "hook_removal_sweep::progress::receipt::tests::"
                    "occupied_backup_root_skips_and_acknowledged_finish_retires_only_receipt_data",
                ),
                # Native no-follow inverse output removal.
                (
                    "--exact",
                    "transition_files::tests::tests_output_removal::"
                    "no_follow_inverse_removal_preserves_symlinked_parent_target",
                ),
                (
                    "--exact",
                    "transition_files::tests::tests_output_removal::"
                    "no_follow_output_restores_declared_mode_and_removal_is_idempotent",
                ),
                # Browser protocol relay.
                (
                    "browser_relay",
                    "mcp_relay_started_browser",
                    "mcp_relay_browser",
                    "secret_store_platform",
                    "browser_secret",
                ),
                # Workspace box: one copy for the whole list, one copy-back, undo.
                ("windows_box", "--nocapture"),
                # The runtime's own launch of that box, and the line Codex starts it with.
                ("contained_workspace_sink", "codex_hook_bridge::contain", "--nocapture"),
                # A per-user Python started from a private copy.
                ("windows_readonly::python", "--nocapture"),
                # A hook program that is missing, damaged or stopped still stops the call.
                ("claude_hook_fail_closed", "--nocapture"),
                ("codex_hook_fail_closed", "--nocapture"),
                # `Path` and a missing `HOME`, read as Windows and Git read them.
                ("hook_env_stamp", "--nocapture"),
                # The short hook route takes the folders Windows names, and only those.
                ("codex_hook_bridge_direct", "--nocapture"),
                # A package context is built from Windows paths, not refused.
                ("package_context_build_op", "context_digest::windows_tests", "--nocapture"),
            ),
        ),
        # Output-root identity and protected-directory publication must run
        # on Windows, where this crate's native copy-back is compiled.
        Target(
            "guard-contained-process",
            ("-p", "guard-contained-process", "--lib"),
            (
                (
                    "--exact",
                    "windows::publish::tests::a_missing_protected_output_root_is_not_created_even_when_empty",
                ),
                (
                    "--exact",
                    "windows::publish::tests::a_protected_ancestor_of_an_output_root_is_not_created",
                ),
                (
                    "--exact",
                    "windows::publish::tests::an_existing_protected_output_root_can_keep_ordinary_children",
                ),
                (
                    "--exact",
                    "windows::publish::tests::a_protected_output_root_removed_after_the_survey_is_not_recreated",
                ),
                (
                    "--exact",
                    "windows::publish::tests::protected_output_root_stays_bound_until_apply_finishes",
                ),
            ),
        ),
    ),
    "command": (
        Target(
            "guard-command-integration",
            ("-p", "guard-command", "--test", "integration"),
            (
                # Compound command routing.
                ("pretool_windows_compound_shapes", "--nocapture"),
                # Heredoc workspace spelling.
                ("pretool_python_heredoc_workspace_path", "--nocapture"),
                # Browser launch rows and the shipped command source fixtures.
                ("browser_launch_gate_rows", "portable_command_source_fixtures"),
                # Review kept where the container cannot start.
                ("pretool_windows_container_probe", "--nocapture"),
                # A complete per-user Python is contained; a look-alike keeps its review.
                ("pretool_windows_user_python_base", "--nocapture"),
                # An unproven list enters the box whole, or keeps its review.
                ("pretool_windows_contained_entry", "--nocapture"),
                # Folders in the user home that only the user may change.
                ("pretool_cd_into", "--nocapture"),
                # Absolute paths the box layer cannot move.
                ("box_layer_paths", "--nocapture"),
                # Package contexts and the launches a saved approval can reuse.
                ("package_context_windows", "--nocapture"),
            ),
        ),
        # A hidden index entry must not be mistaken for an absent sparse path.
        # Each exact selection fails independently if a platform test is missing.
        Target(
            "guard-command-hidden-index",
            ("-p", "guard-command", "--lib"),
            (
                (
                    "--exact",
                    "pretool::workspace_contained::removal::inner_checkouts::hidden_index_tests::"
                    "malformed_hidden_index_records_and_uncertain_metadata_keep_review",
                ),
                (
                    "--exact",
                    "pretool::workspace_contained::removal::inner_checkouts::hidden_index_tests::"
                    "a_missing_checkout_is_not_a_sparse_omission_but_a_missing_leaf_is",
                ),
                (
                    "--exact",
                    "pretool::workspace_contained::removal::inner_checkouts::hidden_index_tests::"
                    "windows_hidden_paths_reject_drive_unc_and_backslash_spellings",
                ),
                (
                    "--exact",
                    "pretool::workspace_contained::removal::inner_checkouts::hidden_index_tests::"
                    "a_hidden_path_beneath_a_junction_is_not_a_sparse_omission",
                ),
                (
                    "--exact",
                    "pretool::workspace_contained::removal::inner_checkouts::inventory_limits_tests::"
                    "leaf_only_output_at_the_depth_boundary_is_complete",
                ),
                (
                    "--exact",
                    "pretool::workspace_contained::removal::inner_checkouts::inventory_limits_tests::"
                    "entry_limit_is_incomplete_only_when_an_entry_remains",
                ),
                (
                    "--exact",
                    "pretool::workspace_contained::removal::inner_checkouts::inventory_limits_tests::"
                    "exact_checkout_limit_does_not_discard_remaining_ordinary_entries",
                ),
                (
                    "--exact",
                    "pretool::workspace_contained::removal::inner_checkouts::inventory_limits_tests::"
                    "a_metadata_error_is_not_an_empty_inventory_but_a_file_is",
                ),
                (
                    "--exact",
                    "pretool::workspace_contained::removal::tests::"
                    "only_missing_metadata_proves_a_removal_target_absent",
                ),
                # Case-variant marker identity, nofollow and bounded traversal.
                (
                    "--exact",
                    "pretool::workspace_contained::removal::inner_checkouts::search::tests::"
                    "marker_identity_distinguishes_missing_and_different_objects",
                ),
                (
                    "--exact",
                    "pretool::workspace_contained::removal::inner_checkouts::search::tests::"
                    "marker_identity_does_not_follow_a_junction",
                ),
                (
                    "--exact",
                    "pretool::workspace_contained::removal::inner_checkouts::search::tests::"
                    "marker_leaf_handles_deny_rename_until_released",
                ),
                (
                    "--exact",
                    "pretool::workspace_contained::removal::inner_checkouts::search::tests::"
                    "case_variant_marker_follows_disk_identity",
                ),
                (
                    "--exact",
                    "pretool::workspace_contained::removal::inner_checkouts::search::tests::"
                    "distinct_case_variant_directory_is_searched_within_limits",
                ),
            ),
        ),
        # Restricted test launch budget and pipe merge, private desktop probe, and
        # first use of a new private directory by several callers at once.
        Target(
            "guard-runtime-windows-process",
            ("-p", "guard-runtime-windows-process", "--lib"),
            (
                ("restricted_output_launch", "--nocapture"),
                ("private_desktop", "--nocapture"),
                ("created_directory",),
                ("--exact", "windows::bound_open::tests::missing_volume_or_file_id_is_not_an_alias_identity"),
            ),
        ),
        # Box layer: undo record, copy-back and restore; a run's time limit.
        Target("guard-undo-journal", ("-p", "guard-undo-journal", "--lib"), (("write_ahead", "--nocapture"),)),
        Target(
            "guard-contained-process",
            ("-p", "guard-contained-process", "--lib"),
            (("box_layer", "publish", "withheld_left", "time_limit", "--nocapture"),),
        ),
        Target("guard-browser-relay", ("-p", "guard-browser-relay", "--lib"), ((),)),
    ),
}
