#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::Value;

mod agent_network_capability;
pub use agent_network_capability::*;
mod agent_network_envelope;
pub use agent_network_envelope::*;
mod agent_network_hooks;
pub use agent_network_hooks::*;
mod agent_network_context;
pub use agent_network_context::*;
mod agent_network_work;
pub use agent_network_work::*;
mod adapter_state_integrity;
pub use adapter_state_integrity::*;
mod aibom_report_summaries;
pub use aibom_report_summaries::*;
mod approval_contracts;
pub use approval_contracts::*;
mod host_refusal_catalog;
pub use host_refusal_catalog::host_refusal_catalog;
mod approval_extension_recommendation;
pub use approval_extension_recommendation::*;
mod approval_gate;
pub use approval_gate::*;
mod approval_reuse;
pub use approval_reuse::*;
mod effect_bounds;
pub use effect_bounds::valid_selector;
mod effect_documents;
pub use effect_documents::*;
mod effect_model;
pub use effect_model::*;
mod effect_policy;
pub use effect_policy::*;
mod effect_registry;
pub use effect_registry::*;
mod effect_review;
pub use effect_review::*;
mod presence;
pub use presence::*;
mod composio_role;
pub use composio_role::*;
mod extension_allow_hint;
pub use extension_allow_hint::*;
mod extension_control;
pub use extension_control::*;
mod extension_control_mutation;
pub use extension_control_mutation::*;
mod extension_control_prepared;
pub use extension_control_prepared::*;
mod extension_control_preview;
pub use extension_control_preview::*;
mod extension_control_terminal;
pub use extension_control_terminal::*;
mod github_cli_classify;
pub use github_cli_classify::*;
mod command_job_plan;
pub use command_job_plan::*;
mod github_workflow_prepare;
pub use github_workflow_prepare::*;
mod protect_advisory_merge;
pub use protect_advisory_merge::*;
mod protect_request;
pub use protect_request::*;
mod portable_project_identity;
pub use portable_project_identity::*;
mod git_execution_safety;
pub use git_execution_safety::*;
mod compound_git_inspection;
pub use compound_git_inspection::*;
mod approval_bulk_eligibility;
pub use approval_bulk_eligibility::*;
mod codex_request_resume;
pub use codex_request_resume::*;
mod approval_queue_identity;
pub use approval_queue_identity::*;
mod approval_resolution_plan;
pub use approval_resolution_plan::*;
mod approval_reuse_diagnostic;
pub use approval_reuse_diagnostic::*;
mod codex_tool_output;
pub use codex_tool_output::*;
mod policy_bundle_authority;
pub use policy_bundle_authority::*;
mod claim_approval_reuse;
pub use claim_approval_reuse::*;
mod guard_store;
pub use guard_store::*;
mod policy_decision_lookup;
pub use policy_decision_lookup::*;
mod policy_document_decision;
pub use policy_document_decision::*;
mod native_hook_receipt;
pub use native_hook_receipt::*;
mod native_command_observations;
pub use native_command_observations::*;
mod native_command_controls;
pub use native_command_controls::*;
mod approval_v4_contracts;
pub use approval_v4_contracts::*;
mod workspace_review_contracts;
pub use workspace_review_contracts::*;
mod archive_inspection;
pub use archive_inspection::*;
mod content_decode;
pub use content_decode::*;

mod archive_acquisition;
pub use archive_acquisition::*;
mod execution_environment;
pub use execution_environment::*;
mod context_digest;
pub use context_digest::*;
mod python_text;
pub use python_text::{is_python_space, python_strip};
mod local_cli_identity;
pub use local_cli_identity::*;
mod approval_scope;
pub use approval_scope::*;
mod approval_resolution_eligibility;
pub use approval_resolution_eligibility::*;
mod command_capability;
pub use command_capability::*;
mod command_envelope;
pub use command_envelope::*;
mod approval_persist_select;
pub use approval_persist_select::*;
mod approval_scope_select;
pub use approval_scope_select::*;
mod contained_wrapper_plan;
pub use contained_wrapper_plan::*;
mod artifact_content_hash;
pub use artifact_content_hash::*;
mod codex_hook_file_identity;
pub use codex_hook_file_identity::*;
mod codex_hook_manifest_verify;
pub use codex_hook_manifest_verify::*;
mod hook_artifact_facts;
pub use hook_artifact_facts::*;
mod hook_render;
pub use hook_render::*;
mod approval_proof;
mod cursor_observer_proof;
mod extension_control_authority;
mod hook_authority_state;
mod local_cli_help_parse;
mod policy_integrity_rows;
pub use approval_proof::*;
pub use cursor_observer_proof::*;
pub use extension_control_authority::*;
pub use hook_authority_state::*;
pub use local_cli_help_parse::*;
pub use policy_integrity_rows::*;
mod hook_adapter;
pub use hook_adapter::*;
mod hook_artifact_compose;
pub use hook_artifact_compose::*;
mod hook_artifact_compose_policy_tail;
pub use hook_artifact_compose_policy_tail::*;
mod consumer_artifact_compose;
pub use consumer_artifact_compose::*;
mod consumer_artifact_project;
pub use consumer_artifact_project::*;
mod connector_setup;
pub use connector_setup::*;
mod local_cli_grant;
pub use local_cli_grant::*;
mod local_cli_reallow;
pub use local_cli_reallow::*;
mod artifact_risk;
pub use artifact_risk::*;
mod local_tool_eligibility;
pub use local_tool_eligibility::*;
mod local_tool_grant;
pub use local_tool_grant::*;
mod contributed_mcp_decision;
pub use contributed_mcp_decision::*;
mod local_mcp_grant;
pub use local_mcp_grant::*;
mod cisco_preflight;
pub use cisco_preflight::*;
mod mcp_proxy_decision;
pub use mcp_proxy_decision::*;
mod daemon_lifecycle_decision;
pub use daemon_lifecycle_decision::*;
mod mcp_sensitive_read;
pub use mcp_sensitive_read::*;
mod request_context;
pub use request_context::*;
mod skill_directory_identity;
pub use skill_directory_identity::*;
mod browser_mcp_intent;
pub use browser_mcp_intent::*;
mod browser_action;
pub use browser_action::*;
mod browser_call_facts;
pub use browser_call_facts::*;
mod browser_action_steps;
pub use browser_action_steps::*;
mod browser_secret_input;
pub use browser_secret_input::*;
mod provider_signal;
pub use provider_signal::*;
mod provider_integration;
pub use provider_integration::*;
mod credential_adapter;
pub use credential_adapter::*;
mod secret_delivery;
pub use secret_delivery::*;
mod secret_lease;
pub use secret_lease::*;
mod secret_provider;
pub use secret_provider::*;
mod secret_request;
pub use secret_request::*;
mod risk_action_config;
pub use risk_action_config::*;
mod harness_posture_config;
pub use harness_posture_config::*;
mod runtime_detector_run;
pub use runtime_detector_run::*;
mod runner_authority;
pub use runner_authority::*;
mod retry_lineage_capture;
pub use retry_lineage_capture::*;
mod mcp_runtime_evidence;
pub use mcp_runtime_evidence::*;
mod mcp_tool_evidence;
pub use mcp_tool_evidence::*;
mod mcp_tool_policy;
pub use mcp_tool_policy::*;
mod mcp_tool_policy_decide;
pub use mcp_tool_policy_decide::*;
mod mcp_tool_call_identity;
pub use mcp_tool_call_identity::*;
mod mcp_classification;
pub use mcp_classification::*;
mod mcp_stdio_session;
pub use mcp_stdio_session::*;
mod command_effect;
pub use command_effect::*;
mod command_policy_decision;
pub use command_policy_decision::*;
mod reviewed_invocation_bindings;
pub use reviewed_invocation_bindings::*;
mod canonical_json;
pub use canonical_json::*;

mod utc_timestamp;
pub use utc_timestamp::*;

mod native_runtime_values;
pub use native_runtime_values::*;
mod install_checks;
pub use install_checks::*;
mod generic_hook_payload;
pub use generic_hook_payload::*;
mod hook_decision;
pub use hook_decision::*;
mod hook_decision_artifact_finalize;
pub use hook_decision_artifact_finalize::*;
mod hook_decision_artifact_reuse_step;
pub use hook_decision_artifact_reuse_step::*;
mod hook_route;
pub use hook_route::*;
mod hook_pretool_floor;
pub use hook_pretool_floor::*;
mod hook_containment_route;
pub use hook_containment_route::*;
mod hook_review_response;
pub use hook_review_response::*;
mod claude_permission_verdict;
pub use claude_permission_verdict::*;
mod hook_decision_permission_persist;
pub use hook_decision_permission_persist::*;
mod daemon_handler;
pub use daemon_handler::*;
mod daemon_route;
pub use daemon_route::*;
mod native_exact_action;
pub use native_exact_action::*;
mod native_bash_subject;
pub use native_bash_subject::*;
mod native_script_dependencies;
pub use native_script_dependencies::*;
mod native_bash_launch;
pub use native_bash_launch::*;
mod native_bash_review;
pub use native_bash_review::*;
mod native_bash_activity;
pub use native_bash_activity::*;
mod native_bash_ack;
pub use native_bash_ack::*;

mod workflow_capability;
pub use workflow_capability::*;
mod workflow_capability_transitions;
pub use workflow_capability_transitions::*;
mod workflow_capability_authority_state;
pub use workflow_capability_authority_state::*;

mod signal_contract;
pub use signal_contract::*;

mod decision_lattice;
pub use decision_lattice::*;

mod authoritative_decision;
pub use authoritative_decision::*;

mod package_authority;
pub use package_authority::*;
mod package_audit_projection;
pub use package_audit_projection::*;
mod package_protect_finalize;
pub use package_protect_finalize::*;
mod package_evaluation_view;
pub use package_evaluation_view::*;
mod package_workspace_scope;
pub use package_workspace_scope::*;
mod supply_chain_egress;
pub use supply_chain_egress::*;

mod contained_execution;
pub use contained_execution::*;
mod shim_admin;
pub use shim_admin::*;
mod package_context_build;
pub use package_context_build::*;
mod data_flow_analyze;
pub use data_flow_analyze::*;
mod prompt_requests;
pub use prompt_requests::*;
mod business_action;
pub use business_action::*;
mod action_fact;
mod action_facts;
pub use action_facts::*;
mod action_fact_selector;
pub use action_fact_selector::*;
mod business_dispatch_receipt;
pub use business_dispatch_receipt::*;
mod skill_workflow_preflight;
pub use skill_workflow_preflight::*;
mod runtime_artifact_identity;
pub use runtime_artifact_identity::*;
mod tool_action_identity;
pub use tool_action_identity::*;
mod verified_read_decision;
pub use verified_read_decision::*;
mod verified_read_execute;
pub use verified_read_execute::*;
mod verified_read_plan;
pub use verified_read_plan::*;
mod inventory_item_classification;
pub use inventory_item_classification::*;
mod inventory_source_evidence;
pub use inventory_source_evidence::*;
mod codex_hook_identity;
pub use codex_hook_identity::*;
mod inventory_scan_targets;
pub use inventory_scan_targets::*;
mod inventory_snapshot_digest;
pub use inventory_snapshot_digest::*;
mod command_pack_record;
pub use command_pack_record::*;
mod inventory_url_redaction;
pub use inventory_url_redaction::*;
mod inventory_scan_findings;
pub use inventory_scan_findings::*;
mod network_protection_verify;
pub use network_protection_verify::*;
mod supply_chain_bundle_verify;
pub use supply_chain_bundle_verify::*;
mod trust_attestation_verify;
pub use trust_attestation_verify::*;
mod protection_health_report;
pub use protection_health_report::*;
mod resident_health;
pub use resident_health::*;

pub const NATIVE_PROTOCOL_VERSION: u16 = 1;
pub const GUARD_HOOK_ENVELOPE_V2_SCHEMA: &str = "guard-hook-envelope.v2";
pub const GUARD_HOOK_EDGE_RESULT_V2_SCHEMA: &str = "guard-hook-edge-result.v2";
pub const PRE_TOOL_ACTION_V1_SCHEMA: &str = "guard-pre-tool-action.v1";
pub const PRE_TOOL_RESULT_V1_SCHEMA: &str = "guard-pre-tool-result.v1";
pub const PRE_TOOL_GENERIC_AUTHORITY_V1: &str = "pre-tool-generic-authority-v1";
pub const MAX_NATIVE_REQUEST_BYTES: usize = 6 * 1024 * 1024;
pub const MAX_NATIVE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GuardHookSourceMetadataV2 {
    #[serde(default)]
    pub cwd: Option<String>,
    pub home_dir: String,
    pub guard_home: String,
    #[serde(default)]
    pub source_ref_external_allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_environment: Option<GuardExecutionEnvironmentV1>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GuardHookEnvelopeV2 {
    pub schema: String,
    #[serde(default)]
    pub request_id: Option<String>,
    pub harness: String,
    pub event: String,
    pub raw_payload: Value,
    #[serde(default)]
    pub deadline_budget_ms: Option<u64>,
    pub policy_generation: u64,
    pub policy_snapshot: Value,
    pub source: GuardHookSourceMetadataV2,
    /// Acknowledged Watch posture. It only selects a continuing response
    /// envelope; it never changes the verdict, receipt, or request identity.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recording_only: bool,
    /// The daemon's custom extension rules, which settle a `PreToolUse` with
    /// the answer they change. Only the daemon sends them; without them the
    /// edge reads no rule. They never change the request identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_cli_rules: Option<GuardHookLocalCliRulesV1>,
    /// The daemon asks the resident to record the CLI an answered
    /// `PreToolUse` launches, off the answer path. It never changes the
    /// verdict, receipt, or request identity.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub observe_local_cli: bool,
    /// The daemon asks the edge to queue the answer's receipt with the hook
    /// evidence writer already running for this Guard home, so it need not
    /// submit the receipt in a second request. It never changes the verdict,
    /// receipt, or request identity.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub record_receipt: bool,
    /// With `record_receipt`, the daemon asks the edge to queue a
    /// `PostToolUse` answer's command activity behind its receipt, after the
    /// Composio discovery of a call that succeeded, so it need not submit
    /// them in more requests. It never changes the verdict, receipt, or
    /// request identity.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub record_activity: bool,
    /// The caller understands acknowledgements for partially queued post-tool evidence.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub post_tool_evidence_ack: bool,
    /// The daemon asks the edge to queue a `PreToolUse` answer's command
    /// activity when the daemon returns that answer as the edge rendered it.
    /// The edge may queue it behind a receipt when `record_receipt` is also
    /// set, or independently when only this flag is set. It never changes the
    /// verdict, receipt, or request identity.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub record_pre_tool_activity: bool,
    /// The managed-policy view the daemon holds for a Pi or Oh My Pi
    /// `PostToolUse`: `managed_policy_status`, `managed_policy_hash`,
    /// `managed_locked_settings` and `managed_policy`, the shape the
    /// structured-output resolution reads. The edge answers the structured
    /// content mediation from it. It never changes the verdict, receipt, or
    /// request identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_output_config: Option<Value>,
    /// The argv that starts Guard's CLI, so a `PreToolUse` the edge routes
    /// into the contained sink comes back already rewritten
    /// (`GuardHookEdgeResultV2::containment_rewrite`). Only the daemon sends
    /// it; without it the edge rewrites nothing. It never changes the
    /// verdict, receipt, or request identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub containment_sink: Option<GuardHookContainmentSinkV1>,
}

/// What the edge's containment rewrite needs beyond the envelope: the
/// workspace, home and Guard home are the envelope's `source`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GuardHookContainmentSinkV1 {
    /// The argv prefix that starts Guard's CLI; the sink command follows it.
    pub sink_command: Vec<String>,
    /// The daemon admits the runtime's own sink command on Cursor's
    /// `beforeShellExecution`, so the probe answer may route there.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub native_sink: bool,
}

/// Where the daemon's custom extension rules live and what a command's
/// launch resolves against: the daemon's own home and environment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GuardHookLocalCliRulesV1 {
    /// Absolute path of `guard.db`; must sit directly under the guard home.
    pub store_path: String,
    /// The daemon's home, which the launch resolves `~` against.
    pub user_home: String,
    /// The daemon's environment, which the launch resolves `PATH` against.
    pub env: std::collections::BTreeMap<String, String>,
    /// The daemon's extension-control binding digest. When present, a
    /// reviewed `PreToolUse` answer carries its review evidence
    /// (`GuardHookEdgeResultV2::review_evidence`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_action_control_digest: Option<String>,
    /// Include normalized review identity for daemons that consume it here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub review_payload_facts: bool,
}

/// The custom extension rule for a reviewed `PreToolUse`: a block the
/// daemon returns before any saved decision, or an allow it returns once no
/// saved decision blocks the action. `harness_response` answers either.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GuardHookLocalCliRuleV1 {
    pub blocked: bool,
    pub harness_response: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GuardHookPayloadKindV2 {
    Inline,
    SourceFileRef,
    EncryptedPayloadRef,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardHookEdgeResultV2 {
    pub schema: String,
    pub authority: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub harness: String,
    pub event_name: String,
    pub payload_kind: GuardHookPayloadKindV2,
    pub result: Value,
    /// Whether the native `PreToolUse` result requires the Python adapter to
    /// pause for an approval. Rust derives this from `minimum_action` and
    /// checks it before the edge is returned, so the adapter never classifies
    /// policy actions itself.
    #[serde(default)]
    pub requires_approval: bool,
    /// Whether a recording-only `PreToolUse` answer is returned as-is instead
    /// of entering the daemon's approval and containment control path. Rust
    /// derives this from the envelope posture and the checked result, so the
    /// adapter does not classify Watch outcomes from policy fields.
    #[serde(default)]
    pub recording_only_response: bool,
    /// The custom extension-rule outcome the edge returned for this
    /// `PreToolUse`, when one was evaluated. The adapter uses this stamp to
    /// route a blocked rule response without reinterpreting the rule object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_cli_rule_blocked: Option<bool>,
    /// The harness-specific JSON a hook must print for `result`, rendered by
    /// the resident so no other layer interprets the verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_response: Option<Value>,
    /// Which containment step `result` takes (`none`, `sink` or `grant`; only
    /// a PreToolUse answer is ever routed), the same answer the
    /// `containment_route` decision gives, so a hook routes the call without a
    /// second round trip.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub containment_route: Option<String>,
    /// The edge's rewrite of a `sink` route, when the envelope carried
    /// `containment_sink`: `routed` when `harness_response` is the allow that
    /// runs the call in the sink, `kept` when the receipt stands. Absent when
    /// the edge did not rewrite; a hook then asks `containment_rewrite`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub containment_rewrite: Option<String>,
    /// The daemon's custom extension rule for a reviewed `PreToolUse`, when
    /// one applies. An allowed `PreToolUse` a rule blocks carries the block as
    /// its `harness_response` instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_cli_rule: Option<GuardHookLocalCliRuleV1>,
    /// Whether a saved artifact-scoped block may name the exact command of a
    /// `PreToolUse` the daemon sent its rules for, outside Watch. `false` lets
    /// the daemon skip its saved exact-command block lookup; `true`, or an
    /// absent answer, leaves the lookup to decide.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_command_block: Option<bool>,
    /// The edge queued `receipt` with the running hook evidence writer for
    /// the request's Guard home, as the envelope's `record_receipt` asked, so
    /// the daemon does not submit it again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub receipt_recorded: bool,
    /// The edge also queued the answer's command activity behind `receipt`,
    /// as the envelope's `record_activity` (`PostToolUse`) or
    /// `record_pre_tool_activity` (`PreToolUse`) asked, so the daemon does
    /// not record it again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub activity_recorded: bool,
    /// Discovery was queued but command activity was refused. Resume only the activity.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub post_tool_discovery_recorded: bool,
    /// The Rust-owned transition probe observation, when this answer carries
    /// a valid diagnostic probe and receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transition_hook_observation: Option<Value>,
    /// The retry binding and exact-action token of a reviewed `PreToolUse`,
    /// answered as a `HookReview` query would, when the daemon sent its
    /// extension-control digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_evidence: Option<GuardHookReviewEvidenceV1>,
    /// Rust-owned decision evidence.  The Python edge may only transport it
    /// to a non-authoritative asynchronous consumer.
    pub receipt: NativeHookDecisionReceiptV1,
}

/// Result-safe action classes understood by the native PreToolUse edge.
///
/// The edge deliberately returns the class and bounded operation metadata,
/// never the command, prompt, path, URL, or raw tool arguments that led to
/// the decision.  The request remains inside `GuardHookEnvelopeV2` and is
/// consumed only by the native edge.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PreToolActionTypeV1 {
    Command,
    FileRead,
    FileWrite,
    Package,
    McpTool,
    Network,
    ProcessService,
    Browser,
    Config,
    Prompt,
    Harness,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PreToolOperationV1 {
    Execute,
    Read,
    Write,
    Install,
    Call,
    Request,
    Start,
    Stop,
    Navigate,
    Set,
    Submit,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum NativePromptRiskClassV1 {
    LocalEnvRead,
    SensitiveMaterial,
    ExfilIntent,
    DestructiveIntent,
    SubprocessIntent,
    GuardBypassIntent,
    PromptInjectionIntent,
}

/// Versioned generic PreToolUse result. Keep this contract independent of
/// harness JSON so adapters can only render the native minimum floor.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreToolResultV1 {
    pub schema: String,
    pub version: u16,
    pub authority: String,
    pub action: PreToolActionV1,
    pub decision: String,
    pub policy_action: String,
    pub minimum_action: String,
    pub reason_code: String,
    pub reason: String,
    pub explicitly_benign: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_extensions: Option<NativeCommandObservationsV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prompt_risk_classes: Vec<NativePromptRiskClassV1>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HookSourceFileRefV1 {
    pub version: i64,
    pub path: String,
    pub output_sha256: String,
    pub output_chars: i64,
    #[serde(default)]
    pub tool_input_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HookOutputSummaryV1 {
    pub text_excerpt: String,
    pub excerpt_truncated: bool,
    #[serde(default)]
    pub output_sha256: Option<String>,
    #[serde(default)]
    pub output_chars: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeHookRequestV1 {
    pub protocol_version: u16,
    #[serde(default)]
    pub request_id: Option<String>,
    pub harness: String,
    pub event_name: String,
    pub payload: Value,
    #[serde(default)]
    pub cwd: Option<String>,
    pub home_dir: String,
    pub guard_home: String,
    #[serde(default)]
    pub source_ref_external_allowed: bool,
    #[serde(default)]
    pub observe_mode: bool,
    #[serde(default)]
    pub deadline_budget_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HookReviewResponseV1 {
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub model_output_action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reviewed_output_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reviewed_excerpt: Option<String>,
    pub notice: String,
    pub reason_code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_policy_action: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub observe_mode: bool,
    /// Whether the harness must keep this output away from the model. It is
    /// the edge's own answer rather than something a receiver infers from
    /// `decision` and `model_output_action`, so a later verdict or output
    /// action cannot change what masking means without changing it here.
    ///
    /// It is always serialized, including when false: a receiver that cannot
    /// find the answer withholds the output rather than guessing one.
    #[serde(default)]
    pub output_masked: bool,
}

/// Masking follows the verdict and the output action together: a denial masks,
/// and so does an output action that withholds the original text. An excerpt
/// replacement is not masking -- the model still reads what the review passed.
fn masks_output(decision: &str, model_output_action: &str) -> bool {
    decision == "deny" || model_output_action == "block"
}

impl HookReviewResponseV1 {
    pub fn allow(reason_code: impl Into<String>) -> Self {
        Self {
            decision: "allow".into(),
            reason: None,
            model_output_action: "allow_original".into(),
            reviewed_output_sha256: None,
            reviewed_excerpt: None,
            notice: "none".into(),
            reason_code: reason_code.into(),
            policy_action: Some("allow".into()),
            observed_policy_action: None,
            observe_mode: false,
            output_masked: masks_output("allow", "allow_original"),
        }
    }

    pub fn deny(reason_code: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            decision: "deny".into(),
            reason: Some(reason.into()),
            model_output_action: "block".into(),
            reviewed_output_sha256: None,
            reviewed_excerpt: None,
            notice: "warning".into(),
            reason_code: reason_code.into(),
            policy_action: None,
            observed_policy_action: None,
            observe_mode: false,
            output_masked: masks_output("deny", "block"),
        }
    }

    pub fn reviewed_excerpt(
        reason_code: impl Into<String>,
        reason: impl Into<String>,
        excerpt: String,
    ) -> Self {
        Self {
            decision: "allow".into(),
            reason: Some(reason.into()),
            model_output_action: "replace_with_reviewed_excerpt".into(),
            reviewed_output_sha256: None,
            reviewed_excerpt: Some(excerpt),
            notice: "excerpt".into(),
            reason_code: reason_code.into(),
            policy_action: None,
            observed_policy_action: None,
            observe_mode: false,
            output_masked: masks_output("allow", "replace_with_reviewed_excerpt"),
        }
    }

    pub fn observed(mut self, output_sha256: Option<String>) -> Self {
        if self.decision != "deny" {
            return self;
        }
        let original_reason = self.reason_code.clone();
        self.decision = "allow".into();
        self.reason = None;
        self.model_output_action = "allow_original".into();
        self.reviewed_output_sha256 = output_sha256;
        self.notice = "none".into();
        self.reason_code = format!("observe_{original_reason}");
        self.policy_action = Some("allow".into());
        self.observed_policy_action = Some("block".into());
        self.observe_mode = true;
        self.seal_output_mask();
        self
    }

    /// Re-derive the masking answer from the current verdict and output action.
    ///
    /// Policy may rewrite either one after the review built this response, so
    /// the resident seals the answer on the way out instead of trusting every
    /// writer to keep a derived field in step.
    pub fn seal_output_mask(&mut self) {
        self.output_masked = masks_output(&self.decision, &self.model_output_action);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeCapabilitiesV1 {
    pub protocol_version: u16,
    pub runtime_version: String,
    pub rule_digest: String,
    pub build_sha: String,
    pub target: String,
    pub features: Vec<String>,
    /// Packaged command identity of this binary. Empty when the program
    /// cannot be loaded. The publisher uses these to bind a snapshot to the
    /// runtime that will enforce it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub program_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub catalog_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub trust_digest: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_omits_empty_optionals() {
        let encoded =
            serde_json::to_value(HookReviewResponseV1::allow("output_scan_allow")).unwrap();
        assert!(encoded.get("reason").is_none());
        assert_eq!(encoded["decision"], "allow");
        assert_eq!(encoded["reason_code"], "output_scan_allow");
    }

    #[test]
    fn every_edge_response_carries_its_own_masking_answer() {
        // Masking is the edge's answer, so it must hold for every response the
        // edge can build, including one an observe-mode downgrade rewrote.
        let excerpt = HookReviewResponseV1::reviewed_excerpt("excerpt", "why", "text".into());
        let responses = [
            HookReviewResponseV1::allow("output_scan_allow"),
            HookReviewResponseV1::deny("source_secret_match", "blocked"),
            excerpt,
            HookReviewResponseV1::deny("source_secret_match", "blocked").observed(None),
        ];
        for response in responses {
            assert_eq!(
                response.output_masked,
                masks_output(&response.decision, &response.model_output_action),
                "{} / {}",
                response.decision,
                response.model_output_action
            );
        }
    }

    #[test]
    fn sealing_follows_a_verdict_a_later_writer_rewrote() {
        // Observe mode rewrites a denial into an allow after the review built
        // the response. The seal is what keeps the masking answer honest.
        let mut response = HookReviewResponseV1::deny("source_secret_match", "blocked");
        assert!(response.output_masked);
        response.decision = "allow".into();
        response.model_output_action = "allow_original".into();
        response.seal_output_mask();
        assert!(!response.output_masked);
    }

    #[test]
    fn only_a_denial_or_a_withheld_output_masks() {
        assert!(masks_output("deny", "block"));
        assert!(masks_output("allow", "block"));
        assert!(!masks_output("allow", "allow_original"));
        // An excerpt is what the review passed, so the model may read it.
        assert!(!masks_output("allow", "replace_with_reviewed_excerpt"));
    }

    #[test]
    fn hook_envelope_v2_rejects_unknown_fields() {
        let value = serde_json::json!({
            "schema": GUARD_HOOK_ENVELOPE_V2_SCHEMA,
            "harness": "claude-code",
            "event": "PostToolUse",
            "raw_payload": {},
            "deadline_budget_ms": 100,
            "policy_generation": 1,
            "policy_snapshot": {},
            "source": {
                "home_dir": "/home/test",
                "guard_home": "/home/test/.hol-guard"
            },
            "unexpected": true
        });
        assert!(serde_json::from_value::<GuardHookEnvelopeV2>(value).is_err());
    }

    #[test]
    fn generic_pre_tool_result_rejects_raw_content_and_unknown_fields() {
        let value = serde_json::json!({
            "schema": PRE_TOOL_RESULT_V1_SCHEMA,
            "version": 1,
            "authority": "rust",
            "action": {
                "schema": PRE_TOOL_ACTION_V1_SCHEMA,
                "version": 1,
                "harness": "claude-code",
                "event": "PreToolUse",
                "action_type": "command",
                "operation": "execute",
                "bounded": true,
                "sensitive_target": false
            },
            "decision": "allow",
            "policy_action": "allow",
            "minimum_action": "allow",
            "reason_code": "native_exact_safe_command",
            "reason": "bounded",
            "explicitly_benign": true,
            "command": "must-not-be-in-result"
        });
        assert!(serde_json::from_value::<PreToolResultV1>(value).is_err());
    }
}
