#![forbid(unsafe_code)]
#![recursion_limit = "512"]

mod abom_export;
mod access_graph_snapshot;
mod active_pack_security;
#[path = "adapters/adapter_inventory.rs"]
mod adapter_inventory;
mod adapter_state_integrity_op;
#[path = "adapters/adapter_state_key.rs"]
mod adapter_state_key;
#[cfg(all(test, unix))]
#[path = "adapters/adapter_vectors_tests.rs"]
mod adapter_vectors_tests;
#[cfg(feature = "agent_network_mls")]
#[allow(dead_code)]
mod agent_network_crypto;
mod agent_network_local;
#[cfg(feature = "agent_network_mls")]
mod agent_network_mls;
mod agent_safety_guidance;
mod aibom_artifact;
mod aibom_discovery;
mod aibom_extend;
mod aibom_instruction_trust;
mod aibom_marketplace;
mod aibom_mcp_metadata;
mod aibom_mcp_surface_trust;
mod aibom_op;
mod aibom_paths;
mod aibom_primary_content;
mod aibom_report_summaries_op;
mod aibom_scanner_attribution;
mod aibom_skill_rules;
mod aibom_skills;
mod aibom_stored_export_batch;
mod aibom_stored_export_wire;
mod aibom_stored_skill_path;
mod aibom_symlink;
mod aibom_trust_claims;
#[cfg(all(test, unix))]
mod aibom_vectors_tests;
#[path = "adapters/detection/antigravity_detect.rs"]
mod antigravity_detect;
mod approval;
mod approval_browser_burst;
mod approval_browser_card;
mod approval_browser_provider_rows;
mod approval_browser_surface;
mod approval_bulk_eligibility_op;
mod approval_copy;
mod approval_extension_coverage;
mod approval_extension_recommendation_op;
mod approval_gate_consumers;
mod approval_gate_enrollment;
mod approval_gate_grants;
mod approval_gate_op;
mod approval_gate_pulse;
mod approval_gate_pulse_command;
mod approval_gate_pulse_disable;
mod approval_gate_pulse_enrollment;
mod approval_gate_pulse_setup;
mod approval_gate_pulse_store;
mod approval_gate_pulse_summary;
mod approval_gate_settings;
mod approval_gate_settings_binding;
mod approval_gate_state;
mod approval_gate_verify;
mod approval_link;
mod approval_persist_select_op;
mod approval_proof_op;
mod approval_queue_identity_op;
mod approval_resolution_eligibility_op;
mod approval_resolution_plan_op;
mod approval_reuse;
mod approval_reuse_diagnostic_op;
mod approval_reuse_diagnostic_probes;
#[cfg(test)]
mod approval_reuse_diagnostic_vectors_tests;
mod approval_scope_contract;
mod approval_scope_material;
mod approval_scope_op;
mod approval_scope_select_op;
mod archive_acquisition_op;
mod archive_inspect;
mod archive_inspect_containment;
mod archive_verdict_seam;
mod artifact_content_hash_op;
mod artifact_risk_op;
mod auto_update_state;
mod bash_post_delivery;
#[cfg(unix)]
mod binding_capture_capture;
#[cfg(unix)]
mod binding_capture_crypto;
#[cfg(unix)]
mod binding_capture_fs;
#[cfg(unix)]
mod binding_capture_join;
#[cfg(unix)]
mod binding_capture_json;
#[cfg(unix)]
mod binding_capture_op;
#[cfg(unix)]
mod binding_capture_receipt;
#[cfg(unix)]
mod binding_capture_record;
#[cfg(all(test, unix))]
mod binding_capture_vectors_tests;
mod blocked_request_mode;
mod blood_package;
mod boot_observation;
mod bounded_hook_bridge;
mod bounded_hook_bridge_grok;
mod bounded_hook_bridge_grok_render;
mod bounded_hook_bridge_grok_script;
mod bounded_hook_bridge_hermes;
mod bounded_hook_bridge_remediation;
mod bounded_hook_bridge_render;
mod browser_agent_site_grants;
mod browser_ask_expiry;
mod browser_cli;
mod browser_cli_command;
mod browser_cli_session;
mod browser_connect_cli;
mod browser_connect_guidance;
mod browser_connect_link;
mod browser_debug_ports;
mod browser_delegated_task;
mod browser_doctor;
mod browser_driver_builder_command;
mod browser_driver_connect;
mod browser_driver_connect_receipt;
mod browser_driver_connect_routes;
mod browser_driver_gate_rows;
pub mod browser_driver_ledger;
mod browser_driver_live_draft;
mod browser_driver_other_reason;
mod browser_driver_page_load;
#[cfg(test)]
mod browser_driver_pages_tests;
mod browser_driver_pin;
mod browser_driver_record;
mod browser_driver_running;
mod browser_driver_update;
mod browser_drivers_route;
mod browser_explain_command;
mod browser_fill;
mod browser_fill_relay;
mod browser_grant_eligibility;
mod browser_grant_scope;
mod browser_grant_shape;
mod browser_hold_text;
mod browser_holds_routes;
mod browser_kept_sites;
mod browser_leak;
mod browser_leak_key;
mod browser_live;
mod browser_live_routes;
mod browser_memory_routes;
mod browser_notice_state;
mod browser_notices;
mod browser_open;
#[cfg(test)]
mod browser_opened_pages_tests;
#[cfg(test)]
mod browser_outbound_tests;
mod browser_own_gate;
mod browser_own_last;
mod browser_page_scope;
mod browser_page_tool_mark;
mod browser_prompt_counts;
mod browser_prompt_stats;
mod browser_read_sites;
mod browser_relay_call_cover;
mod browser_relay_call_rules;
mod browser_relay_cli;
mod browser_relay_cover;
mod browser_relay_decider;
mod browser_relay_download;
mod browser_report_prompt_command;
mod browser_route_status;
mod browser_routes;
mod browser_secrets;
mod browser_secrets_cli;
mod browser_secrets_routes;
mod browser_session_end;
mod browser_session_schema;
pub mod browser_session_store;
mod browser_signed_in_routes;
mod browser_site_block_routes;
mod browser_site_deny;
mod browser_site_grant;
mod browser_site_upload;
mod browser_sites_routes;
mod browser_state_cli;
mod browser_team_hook;
mod browser_team_policy;
mod browser_turn;
mod browser_turn_loads;
mod browser_unlisted_tools;
mod browser_user_request;
mod browser_weekly_note;
mod browser_why_command;
mod browser_why_text;
#[cfg(test)]
mod browser_work_mix_tests;
#[cfg(test)]
mod bundle_parse_reuse_tests;
mod business_document_compile;
mod business_review_page;
mod business_source_codec;
mod catalog_provenance;
mod cigar_apps;
mod cisco_containment;
mod cisco_evidence;
mod cisco_plan;
mod cisco_preflight_op;
#[cfg(test)]
mod cisco_preflight_vectors_tests;
mod claim_approval_reuse_op;
#[cfg(test)]
mod claim_consume_local_once_tests;
mod claim_reuse;
mod claim_reuse_binding;
#[cfg(test)]
mod claim_reuse_binding_tests;
#[cfg(test)]
mod claim_reuse_then_tests;
#[cfg(test)]
mod claim_reuse_vectors_tests;
mod claude_code_config;
#[path = "adapters/detection/claude_code_detect.rs"]
mod claude_code_detect;
#[cfg(all(test, unix))]
mod claude_code_vectors_tests;
mod claude_compact_note;
mod claude_compact_note_hook;
mod claude_direct_browsers;
mod claude_guard_question;
mod claude_hook_bridge;
mod claude_hook_bridge_auth;
#[cfg(windows)]
mod claude_hook_bridge_auth_windows;
mod claude_hook_bridge_browser_page;
#[cfg(all(test, unix))]
mod claude_hook_bridge_fixture;
mod claude_hook_bridge_harness;
mod claude_hook_bridge_http;
mod claude_hook_bridge_http_text;
mod claude_hook_bridge_input;
mod claude_hook_bridge_recovery;
mod claude_hook_bridge_render;
mod claude_hook_bridge_supervisor;
mod claude_hook_bridge_transport;
mod claude_hook_bridge_url;
#[path = "adapters/claude_hook_config.rs"]
mod claude_hook_config;
#[cfg(test)]
#[path = "adapters/claude_hook_config_tests.rs"]
mod claude_hook_config_tests;
mod claude_hook_fail_closed;
#[path = "adapters/claude_hook_plan.rs"]
mod claude_hook_plan;
mod claude_mcp_commands;
mod claude_session_start;
mod claude_session_start_contract;
mod claude_session_start_live;
mod cli_copilot_resolution;
mod cli_profiles;
mod cli_runtime_support_op;
#[path = "adapters/detection/cline_detect.rs"]
mod cline_detect;
#[cfg(all(test, unix))]
#[path = "adapters/detection/cline_detect_tests.rs"]
mod cline_detect_tests;
#[path = "adapters/cline_hook_files.rs"]
mod cline_hook_files;
#[cfg(test)]
#[path = "adapters/cline_hook_files_tests.rs"]
mod cline_hook_files_tests;
mod cline_hook_worker;
#[path = "adapters/cline_install_plan.rs"]
mod cline_install_plan;
#[cfg(test)]
#[path = "adapters/cline_install_plan_tests.rs"]
mod cline_install_plan_tests;
#[path = "adapters/cline_paths.rs"]
mod cline_paths;
#[path = "adapters/cline_plugin_render.rs"]
mod cline_plugin_render;
#[cfg(test)]
#[path = "adapters/cline_plugin_render_tests.rs"]
mod cline_plugin_render_tests;
mod cloud_action_envelope;
mod cloud_action_envelope_fields;
mod cloud_actions_access;
mod cloud_actions_connect;
mod cloud_actions_health;
mod cloud_actions_host_apply;
mod cloud_actions_host_config;
mod cloud_actions_status;
mod cloud_exception_lift;
mod cloud_receipt_payload;
#[cfg(test)]
mod cloud_receipt_vectors_tests;
mod cloud_request_payload;
mod cloud_request_snapshot;
mod cloud_request_text;
#[cfg(test)]
mod cloud_request_vectors_tests;
mod cloud_review_ack;
mod cloud_review_batch;
mod cloud_review_event;
mod cloud_sync_privacy;
mod codex_app_server_socket;
mod codex_app_server_target_op;
mod codex_approval_page;
mod codex_config_rpc;
mod codex_config_switch;
#[path = "adapters/detection/codex_detect.rs"]
mod codex_detect;
mod codex_hook_artifacts;
mod codex_hook_authority_record;
mod codex_hook_bridge;
mod codex_hook_bridge_direct;
mod codex_hook_bridge_direct_paths;
mod codex_hook_bridge_direct_resident;
mod codex_hook_bridge_transport;
mod codex_hook_bridge_trust_files;
mod codex_hook_fail_closed;
mod codex_hook_file_identity_op;
mod codex_hook_file_integrity_op;
mod codex_hook_identity;
mod codex_hook_key;
mod codex_hook_launch_result;
mod codex_hook_launch_trust;
mod codex_hook_manifest_auth;
mod codex_hook_manifest_build;
mod codex_hook_manifest_iso_time;
mod codex_hook_manifest_refusal;
mod codex_hook_manifest_verify_op;
mod codex_hook_observation_identity;
mod codex_hook_paths_op;
#[cfg(unix)]
mod codex_hook_private_group;
mod codex_hook_response;
mod codex_hook_trust;
mod codex_hooks;
#[cfg(test)]
mod codex_hooks_parity_tests;
mod codex_host_inventory;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod codex_host_probe;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod codex_host_read;
mod codex_identity;
#[path = "adapters/codex_install_plan.rs"]
mod codex_install_plan;
mod codex_live_operation;
mod codex_live_wait_build;
mod codex_mcp_setup;
mod codex_proxy;
#[path = "adapters/codex_remote_launch.rs"]
mod codex_remote_launch;
#[path = "adapters/codex_remote_prepare.rs"]
mod codex_remote_prepare;
#[path = "adapters/codex_remote_run.rs"]
mod codex_remote_run;
mod codex_request_resume_busy;
mod codex_request_resume_capabilities;
mod codex_request_resume_live;
mod codex_request_resume_op;
mod codex_request_resume_store;
mod codex_request_resume_worker;
mod codex_sandbox_check;
mod codex_sources;
mod codex_thread_continue_op;
mod codex_toml_read;
mod codex_toml_render;
mod codex_value;
#[cfg(all(test, unix))]
mod codex_vectors_tests;
mod command_capability_issue_op;
mod command_capability_op;
mod command_effect;
mod command_effect_pack_security;
mod command_envelope_op;
mod command_expression_validate_op;
mod command_inspection_projection_candidate;
mod command_job_plan_op;
mod command_policy_decide_op;
mod command_policy_repair;
#[path = "adapters/command_probe.rs"]
mod command_probe;
mod command_queue_repair;
mod command_result;
mod command_risk_groups;
mod command_state;
mod composio_role_op;
mod compound_git_args;
mod compound_git_chain;
mod compound_git_facts;
#[cfg(test)]
mod compound_git_facts_tests;
mod compound_git_inspection_op;
#[cfg(test)]
mod compound_git_inspection_op_tests;
#[cfg(all(test, unix))]
mod compound_git_inspection_vectors_tests;
mod compound_git_paths;
mod compound_git_segments;
mod connector_regroup;
mod connector_setup;
mod connector_setup_context_op;
mod connector_setup_rows;
mod consumer_approval_context;
mod consumer_artifact_compose_op;
mod consumer_artifact_compose_runtime;
mod consumer_artifact_project_op;
mod consumer_capabilities;
mod consumer_capability_delta;
mod consumer_evidence;
mod consumer_incident;
mod consumer_low_trust_floor;
mod consumer_mode_contract;
mod consumer_outcome;
mod consumer_result;
mod consumer_url;
mod contained_authorization_plan;
#[cfg(unix)]
mod contained_background;
mod contained_box_facts;
mod contained_denial_collector;
#[cfg(target_os = "macos")]
mod contained_denial_collector_relay;
mod contained_denial_note;
#[cfg(unix)]
mod contained_egress_forward;
#[cfg(unix)]
mod contained_egress_self_check;
mod contained_entry_cli;
#[cfg(unix)]
mod contained_op;
mod contained_output_match;
#[cfg(windows)]
mod contained_output_match_windows;
#[cfg(unix)]
mod contained_overlay_box;
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod contained_pin_check;
#[cfg(unix)]
mod contained_prompt_grants;
mod contained_quiet_pytest;
#[cfg(unix)]
mod contained_root_grant;
mod contained_run_directory;
mod contained_test_request;
#[cfg(unix)]
mod contained_workspace_grant_plan;
#[cfg(unix)]
mod contained_workspace_sink;
#[cfg(windows)]
#[path = "contained_workspace_sink_windows.rs"]
mod contained_workspace_sink;
mod contained_workspace_sink_denial;
mod contained_wrapper_plan_op;
mod content_decode;
mod content_sensitivity_op;
mod context_assistance_action_facts;
mod context_assistance_agent_op;
mod context_assistance_agents;
mod context_assistance_client;
mod context_assistance_data;
mod context_assistance_engine;
mod context_assistance_execution;
mod context_assistance_history;
mod context_assistance_notifications;
mod context_assistance_op;
mod context_assistance_prompt;
mod context_assistance_prompt_files;
mod context_assistance_prompt_generated;
mod context_assistance_prompt_ignore;
mod context_assistance_prompt_words;
mod context_assistance_savings;
mod context_assistance_service;
mod context_cli;
mod context_digest;
mod context_digest_json;
mod context_digest_local_cli;
mod context_digest_package_scripts;
mod context_digest_result_check;
mod context_mcp;
mod context_usage_meter;
mod continuation_authority_op;
mod continuation_claim_wait;
mod continuation_grants;
mod continuation_lineage;
mod continuation_metadata;
mod continuation_resolution_copy;
mod continuation_store;
mod continuation_worker_client;
#[cfg(test)]
mod contributed_mcp_catalog_test_support;
mod contributed_mcp_decision_op;
mod contributor_review_projection;
#[path = "adapters/detection/copilot_detect.rs"]
mod copilot_detect;
mod copilot_hook_commands;
#[path = "adapters/copilot_hook_config.rs"]
mod copilot_hook_config;
#[cfg(test)]
#[path = "adapters/copilot_hook_config_tests.rs"]
mod copilot_hook_config_tests;
#[path = "adapters/copilot_lifecycle_state.rs"]
mod copilot_lifecycle_state;
#[cfg(test)]
#[path = "adapters/copilot_lifecycle_state_tests.rs"]
mod copilot_lifecycle_state_tests;
#[path = "adapters/copilot_mcp_plan.rs"]
mod copilot_mcp_plan;
#[cfg(test)]
#[path = "adapters/copilot_mcp_plan_tests.rs"]
mod copilot_mcp_plan_tests;
#[cfg(all(test, unix))]
mod copilot_vectors_tests;
mod critical_floor_op;
#[path = "adapters/detection/cursor_detect.rs"]
mod cursor_detect;
#[path = "adapters/cursor_editor_plan.rs"]
mod cursor_editor_plan;
#[cfg(test)]
#[path = "adapters/cursor_editor_plan_tests.rs"]
mod cursor_editor_plan_tests;
mod cursor_hook_bridge;
mod cursor_hook_bridge_response;
mod cursor_hook_bridge_script;
#[path = "adapters/cursor_hook_command.rs"]
mod cursor_hook_command;
#[path = "adapters/cursor_hook_config.rs"]
mod cursor_hook_config;
#[cfg(test)]
#[path = "adapters/cursor_hook_config_tests.rs"]
mod cursor_hook_config_tests;
mod cursor_hook_descriptor;
#[path = "adapters/cursor_hook_rebind.rs"]
mod cursor_hook_rebind;
#[cfg(test)]
#[path = "adapters/cursor_hook_rebind_tests.rs"]
mod cursor_hook_rebind_tests;
#[path = "adapters/cursor_hook_script.rs"]
mod cursor_hook_script;
#[path = "adapters/cursor_hook_state.rs"]
mod cursor_hook_state;
#[cfg(test)]
#[path = "adapters/cursor_hook_state_tests.rs"]
mod cursor_hook_state_tests;
mod cursor_observer_proof_op;
mod custom_extension_continuity;
mod custom_extension_suggestion;
mod daemon_cli_reply;
mod daemon_client;
mod daemon_edge;
mod daemon_edge_request_offers;
mod daemon_handler_digits;
mod daemon_handler_fields;
mod daemon_handler_headless;
mod daemon_handler_op;
mod daemon_handler_policy;
mod daemon_handler_requests;
mod daemon_lifecycle_claims;
mod daemon_lifecycle_command;
mod daemon_lifecycle_decision_op;
mod daemon_lifecycle_facts;
mod daemon_lifecycle_inventory;
mod daemon_lifecycle_malformed;
mod daemon_lifecycle_ports;
mod daemon_lifecycle_state;
mod daemon_lifecycle_text;
#[cfg(test)]
mod daemon_lifecycle_unit_tests;
#[cfg(test)]
mod daemon_lifecycle_vectors_tests;
mod daemon_manage;
mod daemon_policy_authority;
mod daemon_recovery;
mod daemon_recovery_contract;
mod daemon_recovery_store;
mod daemon_route_op;
mod daemon_route_paths;
mod daemon_route_resolve;
mod daemon_route_session;
mod dashboard_reconnect;
mod data_flow_analyze_op;
mod decision_authority_op;
#[cfg(test)]
mod decision_authority_vectors_tests;
mod delivery_object;
mod desktop_bootstrap_projection;
mod desktop_core_onedir;
mod desktop_foreign_installs;
mod desktop_foreign_remove;
#[path = "adapters/desktop_hook_proxy.rs"]
mod desktop_hook_proxy;
mod desktop_notification;
mod desktop_review_link;
mod developer_inspection_authority_op;
mod developer_inspection_host;
mod device_key_helper;
#[path = "adapters/detection/devin_detect.rs"]
mod devin_detect;
#[path = "adapters/detection/devin_jsonc.rs"]
mod devin_jsonc;
#[cfg(all(test, unix))]
#[path = "adapters/detection/devin_jsonc_tests.rs"]
mod devin_jsonc_tests;
mod direct_tool_context_op;
#[cfg(test)]
mod direct_tool_context_tests;
mod direct_tool_managed_bun;
mod directory_trust;
mod discovery_placement_op;
mod durable_runtime_collapse;
mod edge;
mod edge_command_pattern_allow;
mod edge_exact_command_allow;
mod edge_exact_command_review;
mod edge_exact_command_spelling;
mod edge_git_push;
mod edge_payload_reference;
mod edge_post_tool_delivery;
mod edge_receipt;
mod edge_review_evidence;
mod edge_session_cascade;
mod edge_structured;
mod effect_review_notice;
#[cfg(unix)]
mod effects_changes;
#[cfg(not(unix))]
#[path = "effects_changes_none.rs"]
mod effects_changes;
mod effects_cli;
mod effects_policy;
mod effects_report;
mod effects_suggest;
mod encrypted_secret_store;
mod evaluation_contract;
mod evaluation_contract_scope;
mod evaluation_evidence_archive;
mod exact_cloud_review;
mod extension_allow_hint_op;
mod extension_control_authority_op;
mod extension_control_mutation_op;
mod extension_control_mutation_prepare;
mod extension_control_op;
mod extension_control_prepared_op;
mod extension_control_preview_op;
mod extension_control_projection_op;
mod extension_control_proof;
mod extension_control_terminal_op;
mod extension_coverage_hint;
mod extension_hint_shape;
mod fleet_posture_inventory;
mod friction_metrics_cli;
/// Parser entry points for `rust/fuzz`; see `fuzz_entry.rs`.
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzz_entry;
#[path = "adapters/detection/gemini_detect.rs"]
mod gemini_detect;
#[cfg(unix)]
mod git_data_links;
mod git_execution_safety_binary;
mod git_execution_safety_checks;
mod git_execution_safety_config;
mod git_execution_safety_op;
mod git_execution_safety_probe;
#[cfg(all(test, unix))]
mod git_execution_safety_push_repo_tests;
#[cfg(all(test, unix))]
mod git_execution_safety_repo_tests;
#[cfg(test)]
mod git_execution_safety_tests;
mod git_rules;
mod git_rules_git;
mod git_rules_inline;
mod git_rules_match;
mod git_rules_state;
mod github_cli_classify_op;
mod github_workflow_context_io;
mod github_workflow_prepare_op;
#[path = "adapters/detection/grok_detect.rs"]
mod grok_detect;
mod grok_executable;
mod grok_executable_paths;
#[path = "adapters/detection/grok_legacy_settings.rs"]
mod grok_legacy_settings;
#[cfg(test)]
#[path = "adapters/detection/grok_legacy_settings_tests.rs"]
mod grok_legacy_settings_tests;
#[path = "adapters/detection/grok_toml_engine.rs"]
mod grok_toml_engine;
#[path = "adapters/detection/grok_toml_scan.rs"]
mod grok_toml_scan;
#[path = "adapters/detection/grok_toml_semantic.rs"]
mod grok_toml_semantic;
#[path = "adapters/detection/grok_user_config.rs"]
mod grok_user_config;
#[path = "adapters/detection/grok_user_config_op.rs"]
mod grok_user_config_op;
#[cfg(all(test, unix))]
#[path = "adapters/detection/grok_user_config_tests.rs"]
mod grok_user_config_tests;
#[cfg(unix)]
mod group_write_trust;
mod guard_cli_grammar;
mod guard_config_coerce;
mod guard_config_harness;
mod guard_config_iso;
mod guard_config_load;
mod guard_config_managed;
mod guard_config_resolve;
mod guard_config_settings_view;
mod guard_config_update;
mod guard_config_update_coerce;
mod guard_config_update_harness;
mod guard_config_update_settings;
mod guard_config_update_value;
mod guard_home_resolve;
mod guard_paths;
mod guard_product_copy;
mod guard_repair_report;
mod guard_shim_profile;
mod guard_store_advisory_cache;
#[cfg(test)]
mod guard_store_advisory_cache_vectors_tests;
mod guard_store_approval_backfill;
mod guard_store_approval_created;
mod guard_store_approval_metadata;
mod guard_store_approval_page_reads;
mod guard_store_approval_queue;
mod guard_store_approval_queue_item;
mod guard_store_approval_queue_result;
mod guard_store_approval_read_rows;
mod guard_store_approval_read_scope;
mod guard_store_approval_reads;
mod guard_store_approval_request;
mod guard_store_approval_resolve;
mod guard_store_approval_row;
mod guard_store_approval_sweep;
mod guard_store_approval_write;
mod guard_store_args;
mod guard_store_claimed_native_allow;
#[cfg(test)]
mod guard_store_claimed_native_review_late_tests;
mod guard_store_claude_review;
mod guard_store_clients;
mod guard_store_cloud_events;
mod guard_store_cmd_activity;
mod guard_store_cmd_api;
mod guard_store_cmd_feedback;
mod guard_store_cmd_lifecycle;
mod guard_store_cmd_maintenance;
mod guard_store_cmd_privacy;
#[cfg(test)]
mod guard_store_cmd_read_vectors_tests;
mod guard_store_cmd_rollups;
#[cfg(test)]
mod guard_store_cmd_vectors_tests;
mod guard_store_cmd_wire;
mod guard_store_codex_live_authority;
mod guard_store_codex_live_completion;
mod guard_store_composio_catalog;
#[cfg(test)]
mod guard_store_composio_catalog_tests;
mod guard_store_connect;
mod guard_store_connect_effective;
#[cfg(test)]
mod guard_store_connect_vectors_tests;
mod guard_store_connector_context;
mod guard_store_consumer_artifact_persistence;
#[cfg(test)]
mod guard_store_consumer_artifact_persistence_tests;
mod guard_store_consumer_history;
#[cfg(unix)]
mod guard_store_contained_root;
mod guard_store_continuity_write;
mod guard_store_db;
mod guard_store_devices;
mod guard_store_effect_command_reach;
mod guard_store_effect_ops;
mod guard_store_effect_presence;
mod guard_store_effect_reviews;
mod guard_store_egress_cloud;
mod guard_store_egress_cluster;
mod guard_store_egress_code_host;
mod guard_store_egress_container;
mod guard_store_egress_credentials;
mod guard_store_egress_database;
mod guard_store_egress_outbox;
mod guard_store_egress_package_feed;
mod guard_store_egress_packs;
mod guard_store_egress_registry;
mod guard_store_egress_secrets;
mod guard_store_egress_session;
mod guard_store_evidence;
mod guard_store_exact_cloud_apply;
mod guard_store_exact_cloud_package;
mod guard_store_exact_cloud_peek;
mod guard_store_fleet_prepared_v3;
mod guard_store_guard_event;
#[cfg(test)]
mod guard_store_guard_event_tests;
mod guard_store_inventory;
#[cfg(test)]
mod guard_store_inventory_page_tests;
#[cfg(test)]
mod guard_store_inventory_vectors_tests;
mod guard_store_json;
mod guard_store_legacy_probe;
mod guard_store_lineage;
mod guard_store_local_cli;
mod guard_store_local_cli_catalog;
#[cfg(test)]
mod guard_store_local_cli_grant_vectors_tests;
mod guard_store_local_cli_grants;
mod guard_store_local_cli_history_replay;
mod guard_store_local_cli_inventory;
mod guard_store_local_cli_inventory_capabilities;
mod guard_store_local_cli_inventory_item;
mod guard_store_local_cli_inventory_rows;
#[cfg(test)]
mod guard_store_local_cli_inventory_rows_tests;
#[cfg(test)]
mod guard_store_local_cli_inventory_tests;
#[cfg(test)]
mod guard_store_local_cli_inventory_vectors_tests;
#[cfg(test)]
mod guard_store_local_cli_mcp_skills_tests;
mod guard_store_local_cli_mcp_snapshot;
#[cfg(test)]
mod guard_store_local_cli_vectors_tests;
mod guard_store_local_mcp_declarations;
mod guard_store_local_mcp_observation;
mod guard_store_local_once_mint;
mod guard_store_managed_installs;
mod guard_store_mcp_policy_requests;
mod guard_store_mcp_provider_reads;
#[cfg(test)]
mod guard_store_mcp_reads_tests;
mod guard_store_mcp_workflow_reads;
mod guard_store_mission_grants;
mod guard_store_native_receipts;
#[cfg(test)]
mod guard_store_native_receipts_tests;
mod guard_store_native_review_consume;
#[cfg(test)]
mod guard_store_native_review_consume_tests;
mod guard_store_native_review_queue;
mod guard_store_native_schema;
mod guard_store_observed_mcp;
mod guard_store_op;
mod guard_store_op_dispatch;
mod guard_store_op_kind;
mod guard_store_org_rules;
mod guard_store_outbox_append;
mod guard_store_outbox_binding;
mod guard_store_outbox_decode;
mod guard_store_outbox_identity;
mod guard_store_outbox_queries;
mod guard_store_outbox_reads;
#[cfg(test)]
mod guard_store_outbox_reads_tests;
mod guard_store_outbox_recover;
mod guard_store_outbox_requeue;
mod guard_store_policy_clear;
mod guard_store_policy_import;
mod guard_store_policy_projection;
mod guard_store_policy_source_context;
#[cfg(test)]
mod guard_store_policy_source_context_vectors_tests;
mod guard_store_policy_source_labels;
mod guard_store_policy_source_rows;
mod guard_store_policy_upsert;
mod guard_store_presence;
mod guard_store_presence_ops;
mod guard_store_queue_live_wait;
mod guard_store_read_state;
mod guard_store_receipt_analytics;
mod guard_store_receipt_approval;
mod guard_store_receipt_decision;
mod guard_store_receipt_envelope;
mod guard_store_receipt_events;
mod guard_store_receipt_reads;
mod guard_store_receipt_redaction;
mod guard_store_receipt_rollups;
mod guard_store_receipt_writes;
#[cfg(test)]
mod guard_store_receipts_vectors_tests;
mod guard_store_review_rejection_counts;
mod guard_store_review_settle;
mod guard_store_sessions;
#[cfg(test)]
mod guard_store_sessions_vectors_tests;
mod guard_store_silent_review;
mod guard_store_state_ops;
#[cfg(test)]
mod guard_store_state_ops_vectors_tests;
mod guard_store_storage_maintenance;
#[cfg(test)]
mod guard_store_storage_maintenance_vectors_tests;
mod guard_store_sync_state;
mod guard_store_temporary_mcp;
mod guard_store_tool_call_evidence;
#[cfg(test)]
mod guard_store_tool_call_evidence_tests;
#[cfg(test)]
mod guard_store_vectors_tests;
mod guard_store_wfcap_authority;
mod guard_store_wfcap_claim;
mod guard_store_wfcap_contract;
mod guard_store_wfcap_control;
mod guard_store_wfcap_ctx;
mod guard_store_wfcap_driver;
mod guard_store_wfcap_error;
mod guard_store_wfcap_frame;
mod guard_store_wfcap_ledger;
mod guard_store_wfcap_ops;
mod guard_store_wfcap_schema;
mod guard_store_wfcap_schema_sql;
mod guard_store_wfcap_state;
mod guard_store_wfcap_wire;
#[cfg(test)]
mod guard_store_workflow_capability_vectors_tests;
mod guard_store_write_cache;
mod hardening;
#[path = "adapters/harness_adapter/mod.rs"]
mod harness_adapter;
#[path = "adapters/harness_attribution.rs"]
mod harness_attribution;
#[path = "adapters/harness_backup_restore.rs"]
mod harness_backup_restore;
#[cfg(test)]
#[path = "adapters/harness_backup_restore_tests.rs"]
mod harness_backup_restore_tests;
mod harness_contract_registry;
mod harness_coverage;
mod harness_coverage_command;
mod harness_diagnostics;
mod harness_diagnostics_readiness;
mod harness_diagnostics_report;
#[path = "adapters/harness_hook_settings.rs"]
mod harness_hook_settings;
#[cfg(test)]
#[path = "adapters/harness_hook_settings_tests.rs"]
mod harness_hook_settings_tests;
mod harness_launcher_artifact;
#[path = "adapters/harness_mcp_discovery.rs"]
mod harness_mcp_discovery;
#[cfg(test)]
#[path = "adapters/harness_mcp_discovery_tests.rs"]
mod harness_mcp_discovery_tests;
mod harness_protection_contract;
mod harness_scanner_coverage;
#[path = "adapters/harness_settings_file.rs"]
mod harness_settings_file;
mod harness_setup_contract;
mod harness_shell_command;
#[path = "adapters/harness_shim_refresh.rs"]
mod harness_shim_refresh;
#[path = "adapters/harness_signer.rs"]
mod harness_signer;
mod harness_version_compat;
mod health_lease_contract;
mod health_lease_state;
mod health_snapshot_binding;
#[path = "adapters/detection/hermes_detect.rs"]
mod hermes_detect;
mod hermes_file_inspect;
#[path = "adapters/hermes_hook_config.rs"]
mod hermes_hook_config;
#[cfg(test)]
#[path = "adapters/hermes_hook_config_tests.rs"]
mod hermes_hook_config_tests;
mod hermes_inspect;
#[path = "adapters/hermes_install_plan.rs"]
mod hermes_install_plan;
mod hermes_printable;
mod hermes_skills;
mod hermes_text;
#[cfg(all(test, unix))]
mod hermes_vectors_tests;
mod hermes_yaml;
mod hermes_yaml_construct;
mod hermes_yaml_resolve;
#[path = "adapters/hook_adapter_op.rs"]
mod hook_adapter_op;
mod hook_approval_context;
#[path = "adapters/hook_approval_wait.rs"]
mod hook_approval_wait;
mod hook_artifact_compose_codex_live_allow;
mod hook_artifact_compose_op;
mod hook_artifact_compose_package_firewall;
mod hook_artifact_compose_package_firewall_entitlement;
mod hook_artifact_compose_policy_lookup;
mod hook_artifact_compose_policy_tail;
mod hook_artifact_compose_prompt;
mod hook_artifact_compose_reuse;
mod hook_artifact_compose_transport;
mod hook_artifact_facts_op;
mod hook_authority_state_op;
mod hook_bridge_daemon_start;
mod hook_bridge_fallback;
#[cfg(unix)]
mod hook_bridge_successor;
mod hook_cli_claude_text;
mod hook_cli_emit;
mod hook_cli_emit_redaction;
mod hook_cli_emit_redaction_text;
mod hook_cli_input;
#[cfg(test)]
mod hook_decision_apply_patch_gate_tests;
mod hook_decision_artifact_directive;
mod hook_decision_artifact_finalize;
mod hook_decision_artifact_reuse_step;
mod hook_decision_artifact_review_route;
#[cfg(all(test, unix))]
mod hook_decision_benign_tool_action_tests;
mod hook_decision_claude_permission_verdict;
mod hook_decision_compose;
mod hook_decision_containment_rewrite;
mod hook_decision_containment_route;
mod hook_decision_directive;
mod hook_decision_finalize;
mod hook_decision_hook_route;
mod hook_decision_native_facts;
#[cfg(all(test, unix))]
mod hook_decision_native_facts_tests;
mod hook_decision_native_permission_persist;
mod hook_decision_op;
mod hook_decision_pretool_floor;
mod hook_decision_review_response;
mod hook_decision_settle;
mod hook_direct;
mod hook_direct_counters;
mod hook_direct_evidence;
#[cfg(any(unix, windows))]
mod hook_direct_readiness;
mod hook_env_stamp;
mod hook_exit_code_op;
mod hook_fail_closed_envelopes;
mod hook_failure_op;
mod hook_launch_scan;
#[path = "adapters/hook_python_identity.rs"]
mod hook_python_identity;
mod hook_removal_presence;
mod hook_removal_prune;
mod hook_removal_sweep;
mod hook_supervisor;
mod hook_watch_posture;
mod html_unescape;
#[cfg(all(test, unix))]
mod mcp_config_discovery_tests;
#[path = "adapters/detection/muse_detect.rs"]
mod muse_detect;
#[cfg(unix)]
mod native_write_journal;
mod pack_lifecycle;
mod pack_preparation;
mod provider_conformance_command;
mod provider_draft_command;
mod pyyaml_dump;
mod restricted_backend;
mod rung_timeline;
mod runtime_output;
mod runtime_output_directory;
mod sandbox_mode_cli;
mod sandbox_switch_cli;
mod scanner_cisco_security;
mod scanner_plugin_trust_rubric;
#[allow(dead_code)]
mod secret_audit;
mod secret_broker;
mod secret_command;
#[allow(dead_code)]
mod secret_delivery;
mod secret_exec;
mod secret_execute;
#[allow(dead_code)]
mod secret_hook;
#[allow(dead_code)]
mod secret_lease;
#[allow(dead_code)]
mod secret_policy;
#[allow(dead_code)]
mod secret_provider_adapter;
mod secret_provider_conformance;
mod secret_reference;
mod secret_store_platform;
#[cfg(unix)]
mod shell_receipt;
#[cfg(unix)]
mod shell_shim;
#[cfg(unix)]
mod shell_shim_grok;
#[cfg(unix)]
mod shell_shim_links;
mod swarm_op;
mod sync_state_ledger;
mod undo_journal_cli;
mod undo_journal_routes;
mod vault_egress_broker;
mod vault_env_parse;
mod vault_native_picker;
mod vault_path_browse;
mod vault_path_import;
mod vault_routes;
mod vault_run;
mod vault_seal;
// The seams the evidence writer runs on. Each is reached through
// hook_evidence_writer_op; the readers also have their own tests.
mod cloud_bundle_command;
mod cloud_bundle_fetch;
mod cloud_bundle_network;
mod cloud_bundle_sync;
mod cloud_command_lease;
mod cloud_command_report;
mod cloud_event_command;
mod cloud_event_sync;
mod cloud_json_request;
mod cloud_oauth_refresh;
mod cloud_pain_signal_sync;
mod cloud_receipt_answers;
mod cloud_receipt_upload;
mod cloud_receipt_upload_rows;
mod cloud_runtime_session_sync;
mod codex_hook_identity_op;
mod command_pack_record_op;
mod dependency_declarations;
mod hook_connector_facts_op;
#[allow(dead_code)]
mod hook_evidence_activity;
#[allow(dead_code)]
mod hook_evidence_composio;
#[allow(dead_code)]
mod hook_evidence_correlation;
#[allow(dead_code)]
mod hook_evidence_store;
#[allow(dead_code)]
mod hook_evidence_store_gate;
#[allow(dead_code)]
mod hook_evidence_store_timeout;
#[allow(dead_code)]
mod hook_evidence_store_wire;
mod hook_evidence_writer_op;
mod hook_launch_approval;
mod hook_launch_cli;
mod hook_launch_groups;
mod hook_launch_session;
mod hook_launch_sessions;
mod hook_package_review_settlement;
mod hook_path_rules;
mod hook_payload_facts_op;
mod hook_policy_admission_op;
mod hook_policy_config;
mod hook_policy_fence_window_op;
mod hook_process_spawn;
mod hook_protection_admission_op;
mod hook_render_op;
mod hook_render_posture;
mod hook_review_admission_plan;
mod hook_review_binding_op;
mod hook_review_pause_effect_op;
mod hook_review_pause_op;
mod hook_review_reuse_completion;
mod hook_worker_route;
mod hook_workspace_convergence;
mod insights_share_payload;
mod installation_continuity;
mod integrations_providers_cli;
mod inventory_export_redaction;
mod inventory_item_classification_op;
mod inventory_scan_findings_op;
mod inventory_scan_targets_op;
mod inventory_snapshot_digest_op;
mod inventory_source_evidence_op;
mod inventory_url_redaction_op;
mod isolation_provider_registry;
mod json_splice;
#[cfg(test)]
mod json_splice_tests;
#[path = "adapters/detection/kimi_detect.rs"]
mod kimi_detect;
#[path = "adapters/detection/kimi_hook_config.rs"]
mod kimi_hook_config;
#[cfg(test)]
#[path = "adapters/detection/kimi_hook_config_tests.rs"]
mod kimi_hook_config_tests;
mod local_authority_integrity_op;
mod local_cli_catalog_presentation;
mod local_cli_change_request;
mod local_cli_discover;
mod local_cli_grant_driver;
mod local_cli_grant_op;
mod local_cli_help;
mod local_cli_help_probe;
mod local_cli_hook_contained;
mod local_cli_hook_grant_plan;
mod local_cli_hook_op;
mod local_cli_identify;
mod local_cli_observer;
mod local_cli_reallow_op;
mod local_cli_script_source;
mod local_identity;
mod local_mcp_grant_identity;
mod local_mcp_grant_launcher;
mod local_mcp_grant_op;
mod local_mcp_probe;
mod local_once_store;
mod local_risk_report;
mod local_skill_index;
mod local_store_read;
mod local_tool_eligibility_op;
mod local_tool_grant_op;
mod macos_code_signing;
mod managed_controls_policy_fields;
mod managed_policy;
mod managed_policy_file_trust;
mod managed_policy_floor;
mod managed_policy_load;
mod managed_policy_load_command;
mod managed_policy_plist;
mod managed_policy_registry;
mod managed_resident;
mod managed_resident_recover;
mod mcp_classification_op;
mod mcp_output;
mod mcp_policy_input;
mod mcp_probe_op;
mod mcp_proxy_actions;
mod mcp_proxy_archive;
#[cfg(test)]
mod mcp_proxy_archive_vectors_tests;
mod mcp_proxy_archive_verify;
#[cfg(all(test, unix))]
mod mcp_proxy_archive_verify_tests;
mod mcp_proxy_catalog;
mod mcp_proxy_decision_op;
#[cfg(test)]
mod mcp_proxy_decision_tests;
#[cfg(test)]
mod mcp_proxy_decision_vectors_tests;
mod mcp_proxy_inline_approval;
mod mcp_proxy_package;
mod mcp_proxy_package_answer;
mod mcp_proxy_postclaim;
mod mcp_proxy_projection;
#[cfg(test)]
mod mcp_proxy_projection_vectors_tests;
mod mcp_proxy_route;
mod mcp_proxy_shlex;
mod mcp_proxy_signals;
mod mcp_registry_page;
mod mcp_registry_search;
mod mcp_registry_setup;
mod mcp_relay;
mod mcp_relay_args;
mod mcp_relay_authority;
mod mcp_relay_box;
mod mcp_relay_box_failure;
mod mcp_relay_browser_managed;
mod mcp_relay_browser_page;
mod mcp_relay_browser_probe_report;
mod mcp_relay_browser_tab;
mod mcp_relay_catalog;
mod mcp_relay_claims;
mod mcp_relay_core;
mod mcp_relay_decide;
mod mcp_relay_host;
mod mcp_relay_lane;
mod mcp_relay_launch;
mod mcp_relay_order;
mod mcp_relay_package_eval;
mod mcp_relay_pending;
mod mcp_relay_ready;
mod mcp_relay_receipt;
mod mcp_relay_resident;
mod mcp_relay_servers;
mod mcp_relay_started_browser;
mod mcp_runtime_evidence_op;
mod mcp_sensitive_read;
#[cfg(test)]
mod mcp_sensitive_read_artifact_tests;
#[cfg(test)]
mod mcp_sensitive_read_vectors_tests;
mod mcp_stdio_session_op;
mod mcp_tool_call_identity_build;
mod mcp_tool_call_identity_op;
mod mcp_tool_evidence_op;
mod mcp_tool_inventory;
mod mcp_tool_policy_composio;
mod mcp_tool_policy_connector;
mod mcp_tool_policy_decide_op;
mod mcp_tool_policy_decision;
mod mcp_tool_policy_effect;
mod mcp_tool_policy_extension;
mod mcp_tool_policy_flow;
mod mcp_tool_policy_grants;
mod mcp_tool_policy_lookup;
mod mcp_tool_policy_provider;
mod mcp_tool_policy_proxy;
mod mcp_tool_policy_revalidate;
mod mcp_tool_policy_site_deny;
mod mcp_trust_spec;
mod mdm_integrity_snapshot;
mod memory_decision_event;
mod memory_decision_receipt;
mod memory_pattern;
mod native_admitted_call;
#[cfg(target_os = "macos")]
mod native_bash_client;
mod native_bash_reply_validation;
mod native_bash_review_descriptor;
mod native_bash_review_scope;
mod native_decision_receipt;
mod native_error_code;
mod native_exact_action_op;
mod native_hook_receipt;
mod native_install_verdict;
mod native_readiness;
mod native_review_link;
mod native_runtime_admission;
mod native_runtime_resilience;
mod network_protection;
mod network_protection_verify_op;
mod network_status_build;
mod network_status_validation;
mod oauth_package_firewall_entitlement;
mod oauth_refresh;
mod oauth_refresh_circuit;
mod oauth_secret_authority;
mod oauth_token_claims;
mod oci_bundle_evidence;
mod oci_bundle_mounts;
mod oci_bundle_op;
#[cfg(test)]
mod oci_bundle_vectors_tests;
mod oci_path;
mod omp_code_mode;
mod omp_yield_input_scan;
mod onefile_extraction_reclaim;
mod onefile_extraction_removal;
mod onefile_open_paths;
mod oneshot;
#[path = "adapters/detection/openclaw_config.rs"]
mod openclaw_config;
#[cfg(all(test, unix))]
#[path = "adapters/detection/openclaw_config_tests.rs"]
mod openclaw_config_tests;
#[path = "adapters/detection/openclaw_detect.rs"]
mod openclaw_detect;
#[cfg(all(test, unix))]
#[path = "adapters/detection/openclaw_detect_tests.rs"]
mod openclaw_detect_tests;
mod openclaw_mcp;
mod openclaw_skills;
mod opencode_command_replace;
#[path = "adapters/opencode_config_normalize.rs"]
mod opencode_config_normalize;
#[cfg(test)]
#[path = "adapters/opencode_config_normalize_tests.rs"]
mod opencode_config_normalize_tests;
#[path = "adapters/detection/opencode_detect.rs"]
mod opencode_detect;
#[path = "adapters/opencode_install_plan.rs"]
mod opencode_install_plan;
#[cfg(test)]
#[path = "adapters/opencode_install_plan_tests.rs"]
mod opencode_install_plan_tests;
#[path = "adapters/opencode_launch.rs"]
mod opencode_launch;
#[path = "adapters/opencode_plugin_render.rs"]
mod opencode_plugin_render;
#[cfg(test)]
#[path = "adapters/opencode_plugin_render_tests.rs"]
mod opencode_plugin_render_tests;
#[path = "adapters/opencode_proxy_entry.rs"]
mod opencode_proxy_entry;
#[path = "adapters/opencode_server_id.rs"]
mod opencode_server_id;
mod orphaned_worker_reap;
mod ownership_acl_verdict;
mod package_approval_action;
mod package_approval_hash_op;
mod package_approval_key;
mod package_audit_projection_op;
mod package_authority_config;
mod package_authority_op;
mod package_command_redaction;
mod package_config_mirror;
mod package_context_build_op;
mod package_evaluation_compose_op;
mod package_evaluation_view_op;
mod package_firewall_refresh;
mod package_intent_extract_op;
mod package_manager_launch_path;
mod package_policy_resolve_op;
mod package_posture_op;
mod package_protect_finalize_op;
mod package_protect_projection_op;
mod package_review_plan_op;
mod package_script_memory;
mod package_workspace_scope_op;
mod paseo_providers;
mod persistence_action_class;
#[path = "adapters/detection/pi_detect.rs"]
mod pi_detect;
#[path = "adapters/pi_extension_render.rs"]
mod pi_extension_render;
#[cfg(test)]
#[path = "adapters/pi_extension_render_tests.rs"]
mod pi_extension_render_tests;
mod pi_glob;
mod pi_hook_bridge;
#[cfg(all(test, unix))]
mod pi_vectors_tests;
mod relay_approved_call;
mod relay_row_browser_call;
mod relay_session_handoff;
mod scanner_action_report;
mod scanner_artifact_graph;
mod scanner_dsh_validation;
mod scanner_ecosystem;
mod scanner_integration_summary;
mod scanner_pr_comment_projection;
mod scanner_release_diff;
mod scanner_rule_guidance;
mod scanner_sarif_projection;
mod update_release_candidate_plan;
mod upgrade_nudge_state;
mod windows_hook_readiness_lease;
#[cfg(test)]
use guard_policy_bundle::delivery as policy_bundle_delivery;
use guard_policy_bundle::{
    families as policy_bundle_families, json as policy_bundle_json, keys as policy_bundle_keys,
    python as policy_bundle_py, time as policy_bundle_time,
};
mod background_loop_gate;
mod plugin_stats_report;
mod plugin_stats_report_request;
mod plugin_telemetry_host;
mod plugin_telemetry_weekly;
mod policy_bundle_cloud_exceptions;
mod policy_bundle_op;
mod policy_bundle_payload_hash;
mod policy_bundle_store_identities;
#[cfg(test)]
mod policy_bundle_transport_tests;
mod policy_decision_lookup_op;
mod policy_delivery_status;
mod policy_document_decide_op;
mod policy_document_op;
mod policy_effective;
mod policy_enforcement;
mod policy_examples_op;
mod policy_file_io;
mod policy_integrity_generation;
mod policy_integrity_resolver;
mod policy_integrity_rows_op;
mod policy_lookup_groups;
mod policy_lookup_local_tool_grant;
mod policy_lookup_portable;
mod policy_lookup_reuse;
mod policy_receipt_explain;
mod policy_runtime_saved;
mod policy_runtime_saved_reuse;
mod policy_shadow_source;
mod policy_shadow_verdict;
mod policy_snapshot_build;
mod policy_snapshot_publish;
mod policy_store;
mod policy_verifier_key_provision;
#[cfg(unix)]
mod posix_hook_ack;
#[cfg(unix)]
mod posix_hook_lease;
mod posix_processes;
mod pre_tool_extension_evidence_op;
mod process_identity;
mod project_identity;
mod project_identity_op;
mod prompt_analyze_op;
mod protect_advisory_merge_op;
mod protect_approval_plan;
mod protect_broker_hold;
mod protect_guidance;
mod protect_request_op;
mod protection_health_report_op;
mod provider_integration_allowed;
pub mod provider_integration_compared;
pub mod provider_integration_decide;
mod provider_integration_decide_bench;
pub mod provider_integration_fixture;
#[cfg(test)]
mod provider_integration_hot_path_tests;
pub mod provider_integration_lookup;
pub mod provider_integration_managed;
pub mod provider_integration_noise;
pub mod provider_integration_proof;
pub mod provider_integration_purge;
pub mod provider_integration_queue;
pub mod provider_integration_quiet;
pub mod provider_integration_routes;
pub mod provider_integration_schedule;
pub mod provider_integration_secret;
pub mod provider_integration_shipped;
pub mod provider_integration_store;
pub mod provider_integration_worker;
mod provider_noise_session;
pub mod provider_script_set;
mod proxy_credentials;
mod publication_inverse_claims;
mod run_presentation;
mod scanner_ci_report;
mod submit_quality_verification;
mod supply_chain_bundle_cache_op;
use guard_runtime_pyjson as pyjson;
#[path = "adapters/detection/qoder_detect.rs"]
mod qoder_detect;
#[path = "adapters/qoder_hook_config.rs"]
mod qoder_hook_config;
mod receipt_embedded_scripts;
#[cfg(test)]
mod registry_popularity_tests;
mod registry_trust;
#[cfg(test)]
mod registry_vectors_tests;
mod release_feed_op;
mod release_manifest_verify;
mod release_manifest_verify_command;
mod release_sbom_admission;
mod remote_mcp_origins;
mod removal_evidence;
mod repair_control;
mod repair_driver;
mod request_context_op;
mod request_context_shell;
mod resident_client;
mod resident_diagnostics;
mod resident_endpoint;
mod resident_health_counters;
mod resident_health_op;
mod resident_hook_edge_envelope;
mod resident_hook_handoff;
mod resident_inspection_host;
mod resident_inspection_services;
mod resident_op_features;
mod resident_ops;
#[allow(dead_code)] // Worker enrollment is not enabled by this OS identity input.
mod resident_peer_identity;
mod resident_process_identity;
mod resident_protocol;
mod resident_query_driver;
mod resident_runtime_verification;
mod resident_state;
mod resident_state_encoding;
mod resident_state_prune;
mod resident_transport;
mod resident_transport_service;
mod resident_update_lock;
mod restricted_linux_launch;
mod restricted_process_ceiling;
mod restricted_pytest_op;
mod retry_lineage_capture_op;
mod review_event_decode;
mod review_policy_memory_plan;
mod reviewed_invocation_bindings_op;
mod rich_command_model_op;
mod risk_action;
mod runner_authority_detector;
mod runner_authority_evaluation;
mod runner_authority_op;
mod runner_authority_signature;
mod runner_cloud_exceptions;
mod runner_cloud_http_error;
mod runner_runtime_session;
mod runner_sync_policy;
mod runner_sync_signals;
mod runner_sync_url;
mod runtime_artifact_identity_op;
mod runtime_cli;
mod runtime_cloud_status;
mod runtime_detector_run_op;
mod runtime_fingerprint;
mod runtime_headline;
mod runtime_identity;
mod runtime_identity_instance_store;
mod runtime_identity_instances;
mod runtime_identity_launch;
mod runtime_identity_launch_shebang;
mod runtime_identity_probe;
mod runtime_identity_probe_format;
mod runtime_identity_probe_layout;
mod runtime_identity_range;
mod runtime_known_vulnerable;
mod runtime_known_vulnerable_source;
mod runtime_transition_record;
mod runtime_upgrade_advice;
mod scanner_analyzer_availability;
mod scanner_category_validation;
mod scanner_manifest_validation;
mod scanner_mcp_discovery;
mod scanner_mcp_discovery_op;
mod scanner_mcp_manifest_trust;
mod scanner_packaged_binary;
mod scanner_packaged_binary_op;
mod scanner_release_binding;
mod scanner_release_declarations;
mod scanner_release_history;
mod scanner_release_scans;
mod scanner_runtime_comparison;
mod scanner_score_dimensions;
mod scanner_security_category;
mod scanner_skill_trust_rubric;
mod scanner_static_verification;
mod secrets_cli;
mod secrets_reference_cli;
mod sensitive_request_op;
#[cfg(all(test, unix))]
#[allow(dead_code, clippy::pedantic)]
#[path = "../../guard-command/tests/sfrs_support/mod.rs"]
mod sfrs_support;
mod shell_helpers_op;
mod shell_request_authority_op;
mod shell_request_inspection_host;
mod shim_op;
mod signal_projection_approval;
mod signal_projection_decode;
mod signal_projection_op;
mod signal_projection_receipt;
#[cfg(test)]
mod signal_projection_vectors_tests;
mod skill_directory_identity_op;
mod skill_document_evidence;
mod skill_identity_canon;
mod skill_identity_discovery;
mod skill_identity_inspect;
mod skill_identity_platform;
mod skill_identity_walk;
mod skill_workflow_preflight_op;
mod sqlite_schema_literals;
mod sqlite_store_approval_schema;
mod sqlite_store_auxiliary_schema;
mod sqlite_store_command_activity_schema;
mod sqlite_store_complete_schema_engine;
mod sqlite_store_general_schema;
#[cfg(test)]
mod sqlite_store_local_cli_legacy_oracle;
#[cfg(test)]
mod sqlite_store_local_cli_regroup;
mod sqlite_store_local_cli_schema;
mod sqlite_store_maintenance_schema;
mod sqlite_store_probe;
mod sqlite_store_receipt_schema;
mod sqlite_store_salvage;
#[cfg(test)]
mod sqlite_store_schema_extended_phase_tests;
#[cfg(test)]
mod sqlite_store_schema_phase_tests;
mod sqlite_store_shadow_schema;
mod sqlite_store_workspace_workflow_schema;
#[cfg(unix)]
mod state_directory_lock;
mod storage_retention;
mod store_quarantine_forensics;
#[cfg(test)]
mod store_vectors_support_tests;
mod strict_json;
mod supervisor_verdict;
mod supply_chain_audit_workspace;
mod supply_chain_bundle_verify_op;
#[cfg(test)]
mod supply_chain_cloud_vectors_tests;
mod supply_chain_egress;
mod supply_chain_eval_caller;
mod supply_chain_eval_rounds;
mod supply_chain_eval_seams;
mod supply_chain_eval_transport;
mod surface_server_handshake;
mod system_proxies;
mod temporary_mcp_grant;
#[cfg(test)]
mod test_paths;
mod tool_action_identity_op;
mod totp;
mod transition_files;
mod transition_hook_observation;
mod trust_attestation_key;
mod trust_attestation_shape;
mod trust_attestation_verify_op;
#[cfg(test)]
#[path = "../../../test_support/unique_nanos.rs"]
mod unique_nanos;
mod user_command_lookup;
mod user_health_state;
mod verified_github_read;
mod verified_read_decision_op;
#[cfg(unix)]
mod verified_read_execute;
mod verified_read_execute_op;
#[cfg(unix)]
mod verified_read_lines;
#[cfg(windows)]
mod windows_box;
#[cfg(all(test, windows))]
mod windows_box_activation_tests;
#[cfg(windows)]
mod windows_node_build;
#[cfg(windows)]
mod windows_node_test;
mod windows_private_state;
mod windows_process_command_lines;
mod windows_process_lifecycle;
#[cfg(windows)]
mod windows_pytest;
#[cfg(windows)]
mod windows_readonly;
mod windows_trusted_directories;
#[cfg(windows)]
mod windows_workspace;
#[cfg(windows)]
mod windows_workspace_python;
#[cfg(any(windows, test))]
mod windows_workspace_read;
mod worker_delivery;
mod workspace_assessment_sync;
mod workspace_audit_batch_metadata;
mod workspace_audit_sync;
mod workspace_command_binding;
mod workspace_findings_carry;
mod workspace_fix;
mod workspace_fix_diff;
mod workspace_fix_fs;
mod workspace_fix_manifest;
mod workspace_fix_verify;
mod workspace_inventory_dependencies;
mod workspace_inventory_files;
mod workspace_inventory_op;
mod workspace_mcp_config;
mod workspace_package_findings;
mod workspace_rule_findings;
mod workspace_runtime_findings;
mod workspace_scan_targets;
mod workspace_skills_scan_op;
mod workspace_snapshot;
mod workspace_snapshot_file;
mod workspace_snapshot_git;
mod zcode_artifacts;
#[path = "adapters/detection/zcode_detect.rs"]
mod zcode_detect;
#[path = "adapters/zcode_hook_settings.rs"]
mod zcode_hook_settings;
#[cfg(test)]
#[path = "adapters/zcode_hook_settings_tests.rs"]
mod zcode_hook_settings_tests;
#[path = "adapters/zcode_hook_surface.rs"]
mod zcode_hook_surface;
#[cfg(test)]
#[path = "adapters/zcode_hook_surface_tests.rs"]
mod zcode_hook_surface_tests;
#[cfg(all(test, unix))]
mod zcode_vectors_tests;

pub(crate) use resident_protocol::{capabilities, encode_response, strict_json_value};
pub(crate) use resident_transport::{
    constant_time_eq, hmac_sha256, BoxedResidentStream, ResidentStream,
};
pub(crate) use resident_transport_service::{
    read_resident_auth_token, resident_stdin_liveness, serve, serve_loopback,
};

pub(crate) use guard_contracts::{MAX_NATIVE_REQUEST_BYTES, MAX_NATIVE_RESPONSE_BYTES};
use std::env;
use std::io::{self, Read, Write};
use std::time::Duration;

const BUILD_SHA: &str = match option_env!("HOL_GUARD_BUILD_SHA") {
    Some(value) => value,
    None => "unknown",
};
const PACKAGE_VERSION: &str = match option_env!("HOL_GUARD_PACKAGE_VERSION") {
    Some(value) => value,
    None => env!("CARGO_PKG_VERSION"),
};
const RESIDENT_PROTOCOL_VERSION: u8 = 2;
const REQUEST_MAGIC: &[u8; 4] = b"HGR2";
const RESPONSE_MAGIC: &[u8; 4] = b"HGS2";
const FRAME_REQUEST_ID_BYTES: usize = 32;
const FRAME_DIGEST_BYTES: usize = 32;
const FRAME_HEADER_BYTES: usize = 4 + FRAME_REQUEST_ID_BYTES + FRAME_DIGEST_BYTES + 4;
const AUTH_TOKEN_BYTES: usize = 32;
const AUTH_NONCE_BYTES: usize = 32;
const AUTH_PROOF_BYTES: usize = 32;
const AUTH_WORKERS: usize = 4;
const AUTH_QUEUE_CAPACITY: usize = 32;
const AUTH_QUEUE_CAPACITY_MAX: usize = 64;
const EVALUATION_WORKERS: usize = 16;
const EVALUATION_QUEUE_CAPACITY: usize = 32;
const AUTHENTICATED_PREFETCH_BYTES: usize = 64 * 1024;
const AUTH_TIMEOUT: Duration = Duration::from_millis(250);
const HEADER_TIMEOUT: Duration = Duration::from_millis(250);
const PAYLOAD_TIMEOUT: Duration = Duration::from_secs(2);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(1);
const SERVER_PROOF_LABEL: &[u8] = b"hol-guard-resident-server-v1\0";
const CLIENT_PROOF_LABEL: &[u8] = b"hol-guard-resident-client-v1\0";
#[cfg(unix)]
const PARENT_LIVENESS_FD_ENV: &str = "HOL_GUARD_PARENT_LIVENESS_FD";

pub(crate) fn evaluation_workers() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().clamp(EVALUATION_WORKERS, 32))
        .unwrap_or(EVALUATION_WORKERS)
}

pub(crate) fn auth_workers() -> usize {
    std::thread::available_parallelism()
        .map(|n| (n.get() / 4).clamp(AUTH_WORKERS, 8))
        .unwrap_or(AUTH_WORKERS)
}

pub(crate) fn evaluation_queue_capacity() -> usize {
    evaluation_workers()
        .saturating_mul(2)
        .clamp(EVALUATION_QUEUE_CAPACITY, 64)
}

pub(crate) fn auth_queue_capacity() -> usize {
    auth_workers()
        .saturating_mul(8)
        .clamp(AUTH_QUEUE_CAPACITY, AUTH_QUEUE_CAPACITY_MAX)
}

fn read_stdin_bounded() -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    io::stdin()
        .take(MAX_NATIVE_REQUEST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| hardening::read_error(&error, "native_request_read_failed"))?;
    if bytes.len() > MAX_NATIVE_REQUEST_BYTES {
        return Err("native_request_too_large".into());
    }
    Ok(bytes)
}

fn write_json<T: serde::Serialize>(value: &T) -> Result<(), String> {
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, value)
        .map_err(|_| "native_response_encode_failed".to_owned())?;
    stdout
        .write_all(b"\n")
        .map_err(|error| hardening::write_error(&error, "native_response_write_failed"))?;
    Ok(())
}

fn write_bytes_response(response: &[u8]) -> Result<(), String> {
    io::stdout()
        .write_all(response)
        .map_err(|error| hardening::write_error(&error, "native_response_write_failed"))?;
    io::stdout()
        .write_all(b"\n")
        .map_err(|error| hardening::write_error(&error, "native_response_write_failed"))?;
    Ok(())
}

/// Whether the egress broker gate under `guard_home` lists `harness`.
#[cfg(unix)]
fn network_broker_serves(guard_home: &std::path::Path, harness: &str) -> bool {
    guard_egress_broker::gate::enabled(guard_home, harness).is_some()
}

fn run() -> Result<(), String> {
    runtime_cli::run()
}

/// Launch the runtime binary: argument dispatch, panic hook, then `run`.
pub fn launch() {
    // Installed as a harness's shell, the runtime is Guard's shell shim and
    // nothing else (ADR 0028).
    #[cfg(unix)]
    if let Some(code) = shell_shim::from_invocation() {
        std::process::exit(code);
    }
    // The runtime also hosts the declarative source-compiler front end so the
    // wheel ships a single native binary. Dispatch before the panic hook so
    // compiler behavior (including its own exit paths) stays identical.
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    // Keychain reads that shell out to `/usr/bin/security` run only while the
    // whole search list is unlocked; the probe never opens a dialog.
    #[cfg(target_os = "macos")]
    guard_command::keychain_interaction::register_search_list_unlocked_probe(
        guard_seatbelt::search_list_unlocked,
    );
    // A network script runs contained, not reviewed, only where the user has
    // turned the egress broker on for its harness.
    #[cfg(unix)]
    guard_command::pretool::register_network_broker_probe(network_broker_serves);
    #[cfg(windows)]
    if windows_readonly::is_command(&arguments) {
        std::process::exit(windows_readonly::main(&arguments));
    }
    #[cfg(windows)]
    if windows_box::is_command(&arguments) {
        std::process::exit(windows_box::main(&arguments));
    }
    if guard_command::source_cli::is_command(&arguments) {
        std::process::exit(guard_command::source_cli::main(arguments));
    }
    // CIGAR's bridges and worker run as private modes of this executable, so
    // local context needs no Python and no second binary.
    if guard_cigar_native::is_command(&arguments) {
        std::process::exit(guard_cigar_native::main(
            &arguments,
            guard_config_load::network_alpha_eligible(),
        ));
    }
    // A Linux box's relay to the egress broker runs as a private mode of this
    // executable, bound read-only into the box.
    #[cfg(unix)]
    if contained_egress_forward::is_command(&arguments) {
        std::process::exit(contained_egress_forward::main(&arguments));
    }
    // So does the check of what a Linux box was granted, before its command.
    #[cfg(unix)]
    if contained_pin_check::is_command(&arguments) {
        std::process::exit(contained_pin_check::main(&arguments));
    }
    // So does the step that mounts a run's overlays for an older bubblewrap,
    // while this process still has one thread, as a new namespace needs.
    #[cfg(unix)]
    if contained_overlay_box::is_command(&arguments) {
        std::process::exit(contained_overlay_box::main(&arguments));
    }
    // The session envelope's conformance probe runs the same way, as the
    // harness of the envelope it checks.
    #[cfg(unix)]
    if contained_workspace_sink::envelope_probe::is_command(&arguments) {
        std::process::exit(contained_workspace_sink::envelope_probe::main(&arguments));
    }
    // The box self-check's probe runs the same way, inside the box it checks.
    #[cfg(unix)]
    if contained_egress_self_check::is_command(&arguments) {
        std::process::exit(contained_egress_self_check::main(&arguments));
    }
    // Neither the hook nor the error path may panic on a closed stderr: a
    // panic inside the panic hook aborts the process and loses the code.
    std::panic::set_hook(Box::new(runtime_output::panic_hook));
    // Browser decisions check Guard's own approval center against this home's daemon state.
    if let Some(guard_home) = runtime_output::failure_guard_home(&arguments) {
        guard_command::browser_guard_origin::set_process_guard_home(guard_home);
    }
    // A fetching package runner goes to the broker where its gate judges
    // package downloads for the harness (GSB-T183).
    guard_command::pretool::package_broker::register(broker_judges_packages);
    if let Err(code) = run() {
        runtime_output::report_launch_failure(&code);
        std::process::exit(2);
    }
}

/// Whether the egress broker is in force for `harness` under `guard_home`
/// and checks every package download at fetch time. A host the broker
/// lends any credential for is forwarded without a package verdict, and a
/// registry can share its host with a git remote or an API, so a runner
/// keeps its review whenever the broker lends credentials at all.
fn broker_judges_packages(guard_home: &std::path::Path, harness: &str) -> bool {
    guard_egress_broker::gate::read(guard_home).is_some_and(|gate| {
        gate.package_verdicts && gate.for_harness(harness).is_some() && gate.credentials.is_empty()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resident_hmac_matches_cross_language_vectors() {
        let token = [7u8; AUTH_TOKEN_BYTES];
        let nonce = [9u8; AUTH_NONCE_BYTES];
        let server = hmac_sha256(&token, SERVER_PROOF_LABEL, &nonce);
        let client = hmac_sha256(&token, CLIENT_PROOF_LABEL, &nonce);
        assert_eq!(
            server,
            [
                0xb8, 0x19, 0x89, 0x8f, 0x11, 0x87, 0x8c, 0x1c, 0x14, 0x84, 0x23, 0xd0, 0x36, 0x1a,
                0x9d, 0xe2, 0x0d, 0x9e, 0xca, 0x3b, 0xb8, 0x6c, 0xe1, 0x21, 0x4c, 0xee, 0x95, 0x7f,
                0x95, 0xbb, 0x06, 0xc4,
            ]
        );
        assert_eq!(
            client,
            [
                0xfe, 0xf8, 0x3d, 0x9f, 0xf5, 0x98, 0x89, 0x22, 0xef, 0x5c, 0x4c, 0x7b, 0x54, 0xd9,
                0xc6, 0x66, 0xab, 0xf4, 0x2f, 0xdf, 0xa8, 0x39, 0x44, 0x8b, 0x57, 0x9f, 0x65, 0x07,
                0x41, 0xd0, 0x6d, 0x97,
            ]
        );
        assert_ne!(server, client);
        assert!(constant_time_eq(&server, &server));
        assert!(!constant_time_eq(&server, &client));
    }

    #[test]
    fn strict_json_rejects_duplicate_keys_and_trailing_values() {
        assert!(strict_json_value(br#"{"a":1,"a":2}"#).is_err());
        assert!(strict_json_value(br#"{"a":1} {}"#).is_err());
    }

    #[test]
    fn strict_json_preserves_numeric_fields_and_literal_serde_marker_objects() {
        let parsed = strict_json_value(
            br#"{"timeout_seconds":6.0,"fraction":0.125,"maximum":1208925819614629174706177,"literal":{"$serde_json::private::Number":"123"}}"#,
        )
        .unwrap();
        assert_eq!(parsed["timeout_seconds"].as_f64(), Some(6.0));
        assert_eq!(parsed["fraction"].as_f64(), Some(0.125));
        assert_eq!(
            parsed["maximum"].as_number().unwrap().as_str(),
            "1208925819614629174706177"
        );
        assert_eq!(parsed["literal"]["$serde_json::private::Number"], "123");
        assert!(strict_json_value(br#"{"value":1e999}"#).is_err());
        assert!(strict_json_value(br#"{"name":1,"name":2}"#).is_err());
    }

    #[test]
    fn strict_json_rejects_deep_and_wide_values() {
        let deep = format!(
            "{}0{}",
            "[".repeat(strict_json::TEST_MAX_JSON_DEPTH + 2),
            "]".repeat(strict_json::TEST_MAX_JSON_DEPTH + 2)
        );
        assert!(strict_json_value(deep.as_bytes()).is_err());
        let wide = format!(
            "[{}]",
            std::iter::repeat_n("0", strict_json::TEST_MAX_JSON_COLLECTION_ITEMS + 1)
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(strict_json_value(wide.as_bytes()).is_err());
    }

    #[test]
    fn strict_json_carries_strings_up_to_the_operation_request_bound() {
        let catalog_capacity_overflow =
            format!("{{\"description\":\"{}\"}}", "x".repeat(2_000_001));
        let parsed = strict_json_value(catalog_capacity_overflow.as_bytes()).unwrap();
        assert_eq!(
            parsed["description"].as_str().map(str::len),
            Some(2_000_001)
        );
        let over_cap = format!(
            "{{\"description\":\"{}\"}}",
            "x".repeat(strict_json::TEST_MAX_JSON_STRING_BYTES + 1)
        );
        assert_eq!(
            strict_json_value(over_cap.as_bytes()).unwrap_err(),
            "native_json_string_too_large"
        );
    }

    #[test]
    fn overload_response_is_constant_and_retryable() {
        assert_eq!(
            resident_protocol::error_response("native_overloaded", true),
            b"{\"error\":\"native_overloaded\",\"retryable\":true}".to_vec()
        );
    }

    #[test]
    fn resident_hmac_changes_with_nonce() {
        let token = [3u8; AUTH_TOKEN_BYTES];
        let mut first_nonce = [1u8; AUTH_NONCE_BYTES];
        let second_nonce = [2u8; AUTH_NONCE_BYTES];
        let first = hmac_sha256(&token, SERVER_PROOF_LABEL, &first_nonce);
        let second = hmac_sha256(&token, SERVER_PROOF_LABEL, &second_nonce);
        assert_ne!(first, second);
        first_nonce[0] ^= 1;
        assert_ne!(first, hmac_sha256(&token, SERVER_PROOF_LABEL, &first_nonce));
    }

    #[test]
    fn resident_worker_pools_scale_within_bounds() {
        let evaluation = super::evaluation_workers();
        let auth = super::auth_workers();
        assert!((EVALUATION_WORKERS..=32).contains(&evaluation));
        assert!((AUTH_WORKERS..=8).contains(&auth));
        assert!((EVALUATION_QUEUE_CAPACITY..=64).contains(&super::evaluation_queue_capacity()));
        assert!(
            (AUTH_QUEUE_CAPACITY..=AUTH_QUEUE_CAPACITY_MAX).contains(&super::auth_queue_capacity())
        );
    }
}
