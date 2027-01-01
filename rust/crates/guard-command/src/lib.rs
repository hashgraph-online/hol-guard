#![forbid(unsafe_code)]
pub mod action_lattice;
pub mod approval_reuse;
pub mod artifact_hash;
#[cfg(test)]
mod artifact_hash_tests;
mod artifact_hash_url;
#[cfg(test)]
mod artifact_hash_url_tests;
pub mod artifact_risk;
pub mod attestation_envelope;
#[cfg(test)]
mod attestation_envelope_tests;
pub mod attestation_payload;
#[cfg(test)]
mod attestation_payload_tests;
pub mod attestation_signature;
#[cfg(test)]
mod attestation_signature_tests;
pub mod attestation_timestamp;
#[cfg(test)]
mod attestation_timestamp_tests;
pub mod attestation_verification;
#[cfg(test)]
mod attestation_verification_tests;
pub mod attestation_verify;
#[cfg(test)]
mod attestation_verify_tests;
pub mod bash_approval;
pub mod benign_request_api;
pub mod blood_free_list;
pub mod blood_index;
pub mod blood_project;
mod blood_releases;
pub mod box_layer_paths;
pub mod browser_action_project;
pub(crate) mod browser_action_target;
pub mod browser_address;
pub mod browser_batch;
pub mod browser_call_facts;
pub mod browser_card;
mod browser_card_page_tool;
pub mod browser_card_provider;
mod browser_card_site;
pub mod browser_card_text;
pub mod browser_cdp_methods;
pub mod browser_change;
pub mod browser_cli_driver;
pub mod browser_download_ledger;
pub mod browser_driver_compile;
pub mod browser_driver_enablement;
pub mod browser_driver_match;
pub mod browser_driver_observe;
pub mod browser_driver_pages;
pub mod browser_driver_step;
mod browser_element_target;
pub mod browser_first_party_drivers;
pub mod browser_frame_scope;
pub mod browser_guard_origin;
pub mod browser_hook_mcp;
pub mod browser_hook_route;
pub(crate) mod browser_launch_args;
pub mod browser_leak_address;
pub mod browser_leak_check;
mod browser_leak_finding;
pub mod browser_leak_index;
mod browser_leak_memory;
pub mod browser_leak_pages;
mod browser_leak_pieces;
mod browser_leak_random;
pub mod browser_leak_step;
mod browser_leak_values;
pub mod browser_local_reach;
pub mod browser_lookalike;
pub(crate) mod browser_loopback_quiet;
pub mod browser_mcp_intent;
mod browser_new_tab;
pub mod browser_omp_eval_action;
pub mod browser_opened_tabs;
pub mod browser_page_origin;
pub mod browser_page_tool;
pub mod browser_permission;
pub mod browser_product_prompt;
pub mod browser_product_step;
pub mod browser_provider_switches;
mod browser_quiet_step;
pub mod browser_relay_action;
mod browser_relay_intent;
mod browser_script_lex;
pub mod browser_script_reads;
pub mod browser_script_scan;
pub mod browser_secret_kind;
pub mod browser_sign_in_state;
pub mod browser_step_kind;
mod browser_tab_elements;
pub mod browser_tab_report;
pub mod browser_upload_files;
pub mod browser_upload_ordinary;
mod bundle_metadata;
pub mod business_gmail_plain;
pub mod business_gmail_wire;
pub mod business_gws_command;
pub mod business_input;
pub mod canonical_command;
pub mod catalog_prepare;
pub mod catalog_read_model;
#[cfg(test)]
mod catalog_read_model_tests;
mod catalog_read_projection;
mod catalog_read_query;
pub mod ci_workflow_risk;
pub mod cloud_action;
pub mod cloud_action_activation;
pub mod cloud_action_binding;
pub mod cloud_action_canonical;
pub mod cloud_action_classifier;
pub mod cloud_action_inspect;
mod cloud_action_inspect_pii;
#[cfg(test)]
mod cloud_action_inspect_tests;
pub mod cloud_action_policy;
pub mod cloud_action_serve;
#[cfg(test)]
mod cloud_action_tests;
pub mod cloud_action_v2;
pub mod cloud_action_v2_consent;
pub mod cloud_action_v2_unclassified;
pub mod cloud_catalog;
pub mod cloud_pack;
pub mod cloud_pack_artifact;
pub mod cloud_pack_cli;
pub mod cloud_pack_connection;
#[cfg(test)]
mod cloud_pack_connection_tests;
#[cfg(test)]
mod cloud_pack_corpus_tests;
pub mod cloud_pack_diff;
pub mod cloud_pack_explain;
#[cfg(test)]
mod cloud_pack_explain_tests;
pub mod cloud_pack_facts;
pub mod cloud_pack_fixtures;
mod cloud_pack_form;
pub mod cloud_pack_generate;
#[cfg(test)]
mod cloud_pack_generate_edge_tests;
mod cloud_pack_generate_mcp;
mod cloud_pack_generate_openapi;
mod cloud_pack_generate_response;
#[cfg(test)]
mod cloud_pack_generate_tests;
#[cfg(test)]
mod cloud_pack_keyed_tests;
pub mod cloud_pack_mail;
#[cfg(test)]
mod cloud_pack_mail_tests;
#[cfg(test)]
mod cloud_pack_mcp_tests;
mod cloud_pack_money;
#[cfg(test)]
mod cloud_pack_money_tests;
pub mod cloud_pack_pattern;
#[cfg(test)]
mod cloud_pack_reconcile_tests;
pub mod cloud_pack_request;
pub mod cloud_pack_response;
#[cfg(test)]
mod cloud_pack_review_tests;
#[cfg(test)]
mod cloud_pack_shape_tests;
pub mod cloud_pack_simulate;
#[cfg(test)]
mod cloud_pack_simulate_tests;
pub mod cloud_pack_sql;
mod cloud_pack_sql_lex;
#[cfg(test)]
mod cloud_pack_sql_tests;
#[cfg(test)]
mod cloud_pack_tests;
pub mod cloud_pack_transport;
#[cfg(test)]
mod cloud_pack_transport_tests;
pub mod cloud_pack_validate;
mod cloud_pack_validate_facts;
mod cloud_pack_validate_request;
pub mod cloud_policy_pack;
pub mod cloud_scrub;
mod cloud_scrub_shell;
mod cloud_scrub_source_search;
mod codex_output_args;
mod codex_output_env;
pub mod command_action_risk_classes;
#[cfg(test)]
mod command_action_risk_classes_tests;
mod command_ascii_comparison;
mod command_candidate_common;
mod command_common_cli_matchers;
pub mod command_expression_match;
pub mod command_pattern_allow;
mod credential_store_names;
pub mod cursor_shell_command;
pub mod editor_task_risk;
pub mod instruction_file_risk;
pub mod passthrough_launcher;
pub mod policy_document;
pub mod python_heredoc_eval;
pub use codex_output_env::{Ctx, GitCheck, GitProbe, InspectionHost};
pub use codex_output_inspection::is_bounded_read_only_filter;
pub mod codex_output_fnmatch;
mod codex_output_fs;
mod codex_output_inspection;
mod codex_output_py;
mod codex_output_search;
mod codex_output_shlex;
mod codex_output_source_paths;
pub mod command_compatibility;
mod command_contained_routine_candidates;
mod command_critical_floors;
#[cfg(test)]
mod command_critical_floors_tests;
mod command_database_matchers;
pub mod command_decision_adapter;
pub mod command_effect_reach;
pub mod command_evaluation;
pub mod command_evaluation_compose;
pub mod command_evaluation_controls;
#[cfg(test)]
mod command_evaluation_lattice_tests;
pub(crate) mod command_evaluation_support;
#[cfg(test)]
mod command_evaluation_tests;
pub mod command_inspection_presentation;
mod command_launcher_floors;
pub mod command_model;
pub mod command_native_factors;
mod command_operand_matchers;
pub mod command_option_parsing;
mod command_parse_surface;
mod command_reviewed_literal;
mod command_segment_parsing;
pub mod command_shadow;
#[cfg(test)]
mod command_shadow_tests;
pub mod command_shell_read_factors;
mod command_specialized_matchers;
mod command_structure;
mod command_structured_matchers;
mod command_tokens;
mod command_verified_read_candidates;
#[cfg(test)]
mod command_verified_read_candidates_tests;
mod command_workspace_write_candidates;
pub mod content_sensitivity;
pub mod contributed_mcp_decision;
mod contributed_mcp_url;
pub mod extension_intent;
pub mod mcp_effect;
mod shell_comment_lines;
pub use contributed_mcp_url::normalized_remote_mcp_url;
mod data_flow;
pub mod dep_map;
pub mod effect_decision;
mod embedded_script_evidence;
#[cfg(test)]
mod embedded_script_evidence_tests;
mod env_wrapper;
pub mod evidence_hash;
#[cfg(test)]
mod evidence_hash_tests;
mod executable_flag_contract;
pub mod extension_control;
pub mod extension_control_terminal;
pub mod extension_evidence;
pub mod extension_trust;
mod github_additional_commands;
pub mod github_capability_contract;
#[cfg(test)]
mod github_capability_contract_tests;
mod github_capability_interaction;
pub mod github_command_capabilities;
#[cfg(test)]
mod github_command_capabilities_tests;
pub mod github_workflow_approval_record;
pub mod github_workflow_authorization;
pub mod github_workflow_descriptor;
pub mod github_workflow_lineage;
#[cfg(test)]
mod github_workflow_lineage_tests;
pub mod github_workflow_operations;
pub mod harness_attribution;
mod harness_config_names;
pub use harness_config_names::{
    sandbox_write_protected, saved_file_steers_harness, steers_harness,
};
pub mod harness_identity;
mod home_path_text;
#[cfg(test)]
mod home_path_text_parity_tests;
pub mod homebrew_intent;
pub mod hook_config_risk;
#[cfg_attr(windows, allow(dead_code))]
mod host_trigger_catalog;
mod inline_shell_quoting;
pub mod jsonc;
#[cfg(unix)]
pub mod launch_identity;
#[cfg(not(unix))]
#[path = "launch_identity_stub.rs"]
pub mod launch_identity;
#[cfg(unix)]
pub mod launch_identity_binding;
mod launch_identity_common;
pub mod launch_identity_environment;
#[cfg(windows)]
mod launch_identity_windows;
// Windows declares it below `launch_identity_windows`; its tests run anywhere.
#[cfg(all(test, not(windows)))]
mod launch_identity_windows_launcher;
pub mod launch_screen;
pub mod lifecycle_scripts_flag;
pub mod local_tool_eligibility;
pub mod mcp_arguments;
pub mod mcp_config_risk;
pub mod mcp_launch_environment;
pub mod mcp_runtime_evidence;
pub mod mcp_skill_firewall;
pub mod mcp_tool_approval;
pub mod mcp_tool_catalog;
pub mod mcp_tool_policy;
pub mod mcp_tool_risk;
pub mod mcp_tool_signals;
pub mod native_command_catalog;
pub mod native_command_controls;
pub mod native_command_extension_evidence;
#[cfg(test)]
mod native_command_extension_evidence_tests;
pub mod native_command_program;
pub mod network_protection_bundle;
pub mod network_url;
pub mod node_build_output;
pub mod npm_source_spec;
pub mod ordered_json;
pub mod output_endpoint_lure;
pub mod output_injection;
#[cfg(any(unix, windows))]
pub mod package_context_build;
pub mod package_execution_context;
mod package_extension_ids;
pub mod package_intent_common;
pub mod package_intent_parser;
pub mod package_manager_command;
pub mod package_manifest_diff;
pub mod package_manifest_sections;
#[cfg(not(guard_source_bootstrap))]
mod packaged_blob;
mod parser_brace_command;
mod parser_executables;
mod parser_find_removal;
mod parser_segments;
mod parser_wrappers;
mod parser_xargs_edit;
mod parser_xargs_signal;
mod powershell_command;
mod powershell_effects;
mod powershell_floors;
mod powershell_parser;
mod powershell_reads;
pub mod protect_request;
pub mod protection_health;
pub mod protection_health_facts;
#[cfg(test)]
mod protection_health_facts_containment_tests;
#[cfg(test)]
mod protection_health_facts_tests;
#[cfg(test)]
mod protection_health_tests;
pub mod provider_integration_compile;
pub mod provider_origin_share;
pub mod public_suffix;
pub mod pytest_argv;
#[cfg(test)]
mod pytest_argv_tests;
mod read_only_fanout;
mod remote_mcp_origin;
pub use remote_mcp_origin::remote_mcp_origin;
pub mod reviewed_invocation_bindings;
pub mod rich_command_model_api;
use parser_executables::*;
use parser_find_removal::find_regenerated_removal;
use parser_segments::*;
use parser_xargs_edit::xargs_sed_edit;
pub mod developer_inspection_authority;
pub mod environment_child_call;
mod environment_name_filters;
pub mod environment_secret_dump;
mod extension_discovery;
pub mod pretool;
pub use pretool::post_merge_hook::skipped_hook_notice;
pub mod runtime_artifact_identity;
#[cfg(test)]
mod runtime_artifact_identity_tests;
mod runtime_read_paths;
mod sandbox_write_rule;
pub mod secret_path_probe;
pub mod secret_path_walk;
pub use sandbox_write_rule::sandbox_write_rule;
mod sed_substitution;
pub mod sensitive_request;
mod sfrs_agent_guidance;
mod sfrs_benign_reads;
mod sfrs_benign_tool_action;
mod sfrs_constants;
mod sfrs_credential_exfil;
mod sfrs_destructive;
mod sfrs_destructive_classifier;
#[cfg(all(test, unix))]
mod sfrs_destructive_vectors;
mod sfrs_developer_graph;
#[cfg(all(test, unix))]
mod sfrs_developer_graph_vectors;
mod sfrs_developer_inspection;
mod sfrs_developer_routines;
#[cfg(all(test, not(windows)))]
mod sfrs_developer_vectors;
mod sfrs_dispatcher;
mod sfrs_dispatcher_request;
#[cfg(all(test, unix))]
mod sfrs_dispatcher_vectors;
mod sfrs_docker_args;
#[cfg(all(test, not(windows)))]
mod sfrs_docker_vectors;
mod sfrs_encoded_commands;
mod sfrs_encoded_payloads;
mod sfrs_environment_secret;
mod sfrs_file_identity;
#[cfg(all(test, unix))]
mod sfrs_fs_vectors;
mod sfrs_gh_actions_env;
mod sfrs_gh_actions_filters;
mod sfrs_gh_actions_read;
mod sfrs_gh_bindings;
mod sfrs_gh_body_file;
mod sfrs_gh_body_file_check;
mod sfrs_gh_body_safety;
mod sfrs_gh_control_flow;
mod sfrs_gh_definitions;
mod sfrs_gh_environment;
mod sfrs_gh_ephemeral_body;
mod sfrs_gh_pr_expansion;
mod sfrs_gh_pyshim;
mod sfrs_gh_redirections;
mod sfrs_gh_service;
mod sfrs_gh_shell;
#[cfg(all(test, not(windows)))]
mod sfrs_gh_shell_vectors;
mod sfrs_gh_static_body_safety;
mod sfrs_git_audit;
mod sfrs_git_cached_diff;
#[cfg(test)]
mod sfrs_git_cached_diff_tests;
mod sfrs_git_fetch;
mod sfrs_git_index;
mod sfrs_git_routines;
#[cfg(all(test, unix))]
mod sfrs_git_routines_tests;
#[cfg(all(test, unix))]
mod sfrs_github_body_vectors;
#[cfg(all(test, not(windows)))]
mod sfrs_github_vectors;
#[cfg(all(test, unix))]
mod sfrs_host_divergence;
#[cfg(all(test, unix))]
mod sfrs_index_vectors;
mod sfrs_interpreter_heredoc;
mod sfrs_interpreter_identity;
mod sfrs_interpreter_launch;
mod sfrs_interpreter_observers;
mod sfrs_interpreter_scripts;
mod sfrs_interpreter_trust;
#[cfg(all(test, unix))]
mod sfrs_interpreter_vectors;
mod sfrs_jq;
mod sfrs_json;
mod sfrs_kubernetes_commands;
mod sfrs_kubernetes_cp;
mod sfrs_kubernetes_heredoc;
mod sfrs_kubernetes_heredoc_scan;
mod sfrs_kubernetes_options;
mod sfrs_kubernetes_support;
#[cfg(test)]
mod sfrs_kubernetes_vectors;
#[cfg(all(test, unix))]
mod sfrs_leaf_vectors;
#[cfg(all(test, unix))]
mod sfrs_net_vectors;
mod sfrs_network_upload;
mod sfrs_node_heredoc;
mod sfrs_node_redaction;
mod sfrs_node_templates;
#[cfg(all(test, unix))]
mod sfrs_node_vectors;
mod sfrs_node_workflows;
mod sfrs_path_word_lookups;
mod sfrs_patterns;
mod sfrs_perl_read_only;
#[cfg(all(test, unix))]
mod sfrs_pr_expansion_vectors;
mod sfrs_pytest_binary;
mod sfrs_pytest_config;
mod sfrs_pytest_config_ini;
mod sfrs_pytest_config_read;
mod sfrs_pytest_config_safety;
mod sfrs_pytest_config_search;
mod sfrs_pytest_config_toml;
mod sfrs_pytest_config_value;
mod sfrs_pytest_env;
mod sfrs_pytest_target;
#[cfg(all(test, unix))]
mod sfrs_pytest_vectors;
mod sfrs_pytest_wrappers;
mod sfrs_python_imports;
mod sfrs_quote_parsing;
mod sfrs_quote_tokens;
#[cfg(all(test, unix))]
mod sfrs_quote_vectors;
#[cfg(test)]
mod sfrs_read_only_filter_tests;
mod sfrs_read_only_filters;
pub mod sfrs_replay;
mod sfrs_replay_context;
mod sfrs_request_data;
mod sfrs_requests;
mod sfrs_routine_dirs;
mod sfrs_routine_move;
mod sfrs_routine_setup;
mod sfrs_routines_support;
#[cfg(all(test, unix))]
mod sfrs_routines_vectors;
mod sfrs_search_filters;
mod sfrs_selectors;
mod sfrs_self_approval;
mod sfrs_sensitive_pipeline;
mod sfrs_shell_classifier;
mod sfrs_shell_classifier_context;
mod sfrs_shell_initial_risk;
mod sfrs_shell_tokens;
mod sfrs_shlex;
mod sfrs_source_edit;
mod sfrs_source_edit_context;
mod sfrs_static_safety;
#[cfg(all(test, not(windows)))]
mod sfrs_static_vectors;
mod sfrs_stdin_sources;
mod sfrs_substitution;
#[cfg(test)]
mod sfrs_token_vectors;
mod sfrs_tool_request;
mod sfrs_typescript_graphql;
mod sfrs_upload_arguments;
mod shell_command_wrappers;
mod shell_conditional;
mod shell_conditional_windows;
pub mod shell_execution_context;
mod shell_execution_context_support;
pub mod shell_helpers;
mod shell_model_limits;
mod shell_plain_ansi_c;
mod shell_read_literal_wrapper;
pub mod shell_request_authority;
#[cfg(test)]
mod shell_secret_read_containment_tests;
mod shell_secret_read_flow;
mod shell_secret_read_glob;
#[cfg(test)]
mod shell_secret_read_glob_tests;
mod shell_secret_read_links;
#[cfg(test)]
mod shell_secret_read_script_operand_tests;
#[cfg(test)]
mod shell_secret_read_search_reader_tests;
mod shell_secret_read_stdin_search;
#[cfg(test)]
mod shell_secret_read_stdin_search_tests;
mod shell_secret_read_support;
pub mod shell_secret_reads;
mod shell_structure;
mod shell_template_reads;
pub mod source_cli;
#[cfg(test)]
mod test_shell_paths;
pub mod tool_action_identity;
#[cfg(test)]
mod tool_action_identity_tests;
pub mod trust_claim;
#[cfg(test)]
mod trust_claim_tests;
mod tsc_project;
pub mod typescript_launch_evidence;
#[cfg(test)]
#[path = "../../../test_support/unique_nanos.rs"]
mod unique_nanos;

pub mod package_context_environment;

mod critical_floor_context;
pub use command_evaluation::CompositeCommandEvaluation;
pub use command_evaluation_compose::{evaluate_command, CommandEvaluationInput};
pub use command_model::parse_shell_command;
// Modules that `use super::*` resolve these names through the root, so rustc
// cannot see this re-export as used; removing it breaks those consumers.
#[allow(unused_imports)]
pub(crate) use command_parse_surface::{
    default_dialect, default_provenance, default_transport, is_fd_dup_redirect,
    parse_command_unbound, parse_explicit_powershell, parse_inline_shell_script,
    parse_posix_command, uncertain, Quote, RawSegment,
};
pub use command_parse_surface::{
    inline_shell_script_text, parse_command, CanonicalCommandV1, CommandModelRequestV1,
    CommandSegmentV1, CommandSpanV1, MAX_COMMAND_BYTES, MAX_COMMAND_SEGMENTS, MAX_COMMAND_TOKENS,
};
pub use critical_floor_context::critical_floor_action;

#[cfg(test)]
#[path = "powershell_parser_tests.rs"]
mod powershell_parser_tests;
#[cfg(test)]
#[path = "parser_tests.rs"]
mod tests;

// RTM-019 pending modules — compile signal only until legs complete
pub mod audit_receipt;
pub mod cloud_audit_sync;
pub mod guard_run_launch;
pub mod install_time_event;
pub mod local_supply_chain;
#[cfg(test)]
mod local_supply_chain_risk_action_tests;
#[cfg(test)]
mod local_supply_chain_saved_claim_tests;
#[cfg(test)]
mod local_supply_chain_stale_policy_tests;
#[cfg(test)]
mod local_supply_chain_timestamp_tests;
pub mod package_approval;
#[cfg(test)]
mod package_intent_exact_decode_tests;
pub mod package_policy_override;
pub mod package_protect_projection;
mod package_shim_invocation;
#[cfg(test)]
mod package_shim_invocation_tests;
pub mod prompt_analysis;
pub mod redacted_command_tokens;
pub mod supply_chain_package_eval;
pub mod target_identities;
pub mod workspace_inventory;
pub mod workspace_launch;
#[cfg(test)]
mod workspace_path_guard_tests;
#[cfg(unix)]
mod workspace_roots;

// RTM-014/017/020/023 pending modules — compile signal only until legs complete.
pub mod aibom_reporting;
pub mod aibom_trust_metadata;
pub mod archive_inspection;
pub mod composition_rules;
pub mod contained_argv;
#[cfg(unix)]
pub mod contained_box_fit;
pub mod contained_box_refusal;
pub mod contained_box_view;
pub mod contained_entry;
#[cfg(test)]
mod contained_entry_tests_support;
#[cfg(unix)]
pub mod contained_execution;
pub mod contained_expectation;
mod contained_git;
mod contained_inline_target;
pub mod contained_program_kind;
pub mod contained_stage_clock;

/// Whether `argv` is a protected Git read the contained planner admits, for
/// the `contained_path` fuzz target, which no operation reaches it through.
#[doc(hidden)]
pub fn git_read_only_invocation(argv: &[String]) -> bool {
    contained_git::read_only_invocation(argv).is_some()
}
pub mod agent_network_transport;
pub mod cloud_actions_offline_display;
#[cfg(unix)]
pub mod contained_cache_seed;
#[cfg(unix)]
pub mod contained_cache_spare;
mod contained_node_tool;
mod contained_package_test;
pub mod contained_path_classes;
mod contained_prefix;
#[cfg(unix)]
pub mod contained_prompt_reads;
mod contained_run_prefix;
#[cfg(unix)]
pub mod contained_runner;
#[cfg(unix)]
pub mod contained_session_tmp;
mod containment_compatibility;
pub mod credential_patterns;
pub mod data_flow_request_artifact;
pub mod data_flow_rules;
pub mod decisions;
pub mod detectors;
pub mod direct_vitest;
mod egress_archive;
pub mod egress_broker;
pub mod egress_caller;
pub mod egress_caller_archive;
pub mod egress_caller_policy;
pub mod egress_proxy_credentials;
mod egress_spool;
pub mod false_positive_rules;
#[cfg(unix)]
mod forwarded_settings;
pub mod guard_sync_transport;
#[path = "adapters/hook/hook_adapter_browser.rs"]
pub mod hook_adapter_browser;
#[path = "adapters/hook/hook_adapter_envelope.rs"]
pub mod hook_adapter_envelope;
#[path = "adapters/hook/hook_adapter_envelope_tables.rs"]
mod hook_adapter_envelope_tables;
#[path = "adapters/hook/hook_adapter_envelope_text.rs"]
mod hook_adapter_envelope_text;
#[cfg(test)]
#[path = "adapters/hook/hook_adapter_omp_tests.rs"]
mod hook_adapter_omp_tests;
#[path = "adapters/hook/hook_adapter_paths.rs"]
pub mod hook_adapter_paths;
#[cfg(test)]
#[path = "adapters/hook/hook_adapter_target_file_tests.rs"]
mod hook_adapter_target_file_tests;
pub mod keychain_interaction;
use guard_hook_payload::{hook_adapter_cline_tables, hook_adapter_pyjson, hook_adapter_pytext};
pub use guard_hook_payload::{
    hook_adapter_prepare, hook_adapter_prepare_cline, hook_adapter_value,
};
pub mod enforcement_mode;
pub mod harness_delivery;
#[cfg(test)]
mod harness_profile_decision_tests;
pub mod harness_profile_set;
#[path = "adapters/hook/hook_adapter_redact.rs"]
mod hook_adapter_redact;
pub use hook_adapter_redact::redacted_tool_input;
#[path = "adapters/hook/hook_adapter_secret_path.rs"]
mod hook_adapter_secret_path;
#[cfg(all(test, unix))]
#[path = "adapters/hook/hook_adapter_vector_tests.rs"]
mod hook_adapter_vector_tests;
mod hook_evidence_deferred_post;
pub mod hook_evidence_writer;
#[cfg(test)]
mod hook_evidence_writer_tests;
pub mod hook_responses;
pub mod inventory_agent_types;
pub mod inventory_contract;
#[cfg(test)]
mod inventory_contract_tests;
pub mod inventory_fingerprints;
pub mod inventory_item_metadata;
pub mod inventory_path_redaction;
pub mod inventory_redaction;
pub mod js_semver;
pub mod linux_artifact_supply_chain;
#[cfg(any(unix, windows))]
pub mod local_mcp_stdio;
#[cfg(all(unix, test))]
mod local_mcp_stdio_launch_tests;
#[cfg(all(unix, test))]
mod local_mcp_stdio_tests;
pub mod mcp_decision;
mod mcp_package_sources;
#[cfg(any(unix, windows))]
pub mod mcp_stdio_session;
pub mod pep440;
pub mod persistence_rules;
mod python_netloc;
mod python_url;
pub mod registry_metadata_transport;
pub mod restricted_archive;
mod restricted_archive_address;
mod restricted_archive_destination;
mod restricted_archive_peer;
mod restricted_archive_stream;
pub mod restricted_archive_transport;
mod restricted_archive_write;
pub mod restricted_command;
#[cfg(unix)]
pub mod restricted_pytest;
pub mod resume_template;
pub mod rung2_offer;
pub mod safe_decode;
#[cfg(unix)]
pub mod sandbox;
#[cfg(unix)]
pub(crate) mod semantic_workspace;
pub mod shims;
pub mod signals;
pub mod skill_content_risk;
pub mod skill_dependency_manifest;
pub mod skill_document_text_evidence;
pub mod skill_identity;
pub mod strict_json;
pub mod supply_chain_bundle;
pub mod supply_chain_bundle_cache_trust;
pub mod supply_chain_package_identity;
pub mod supply_chain_risk;
pub mod supply_chain_support;
pub mod verified_npm;
pub mod verified_read_decision;
#[cfg(test)]
mod verified_read_decision_tests;
pub mod verified_read_plan;
#[cfg(test)]
mod verified_read_plan_tests;
pub mod vite_output;
#[cfg(test)]
mod vite_output_tests;
pub mod windows_path_spelling;
pub mod windows_script_ops;
