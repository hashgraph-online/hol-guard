//! `RunnerAuthority` — resident op owning the `guard run` authority
//! transforms (see `guard_contracts::runner_authority`).
//!
//! Every kind is a deterministic function of its arguments (the `aibom_*`
//! kinds also read the workspace files they are pointed at) and
//! reuses the same authoritative-decision, action-lattice and approval-token
//! code the rest of the resident runs, so there is one rule set. Python ships
//! typed inputs, applies the returned patch and never recomputes an action,
//! reason or signature. Failures are typed `error` results; the caller must
//! treat them as a refusal to launch, never as an allow.

use guard_contracts::{
    RunnerAuthorityRequestV1, RunnerAuthorityResultV1, RUNNER_AUTHORITY_MAX_BYTES,
    RUNNER_AUTHORITY_REQUEST_SCHEMA, RUNNER_AUTHORITY_RESULT_SCHEMA,
};
use guard_policy_snapshot::digest_bytes;
use serde_json::Value;

use super::aibom_op as aibom;
use super::antigravity_detect;
use super::claude_code_detect;
use super::claude_hook_config;
use super::cline_detect;
use super::cline_hook_files;
use super::cline_install_plan;
use super::cline_paths;
use super::cline_plugin_render;
use super::codex_detect;
use super::codex_remote_launch;
use super::context_digest_json::write_canonical_json_with_limit;
use super::copilot_detect;
use super::copilot_hook_config;
use super::copilot_lifecycle_state;
use super::copilot_mcp_plan;
use super::cursor_detect;
use super::cursor_editor_plan;
use super::cursor_hook_config;
use super::cursor_hook_script;
use super::cursor_hook_state;
use super::devin_detect;
use super::devin_jsonc;
use super::gemini_detect;
use super::grok_detect;
use super::grok_legacy_settings;
use super::grok_user_config_op;
use super::harness_backup_restore;
use super::harness_hook_settings;
use super::harness_settings_file;
use super::hermes_detect;
use super::kimi_detect;
use super::kimi_hook_config;
use super::muse_detect;
use super::oci_bundle_op as oci;
use super::openclaw_detect;
use super::opencode_config_normalize;
use super::opencode_detect;
use super::opencode_install_plan;
use super::opencode_launch;
use super::opencode_plugin_render;
use super::pi_detect;
use super::pi_extension_render;
use super::qoder_detect;
use super::qoder_hook_config;
use super::runner_authority_signature as signature;
use super::zcode_detect;
use super::zcode_hook_surface;
use super::{
    browser_route_status as route_status, cloud_receipt_payload as receipt,
    cloud_request_snapshot as snapshot, cloud_sync_privacy as privacy,
};
use super::{runner_authority_detector as detector, runner_authority_evaluation as evaluation};
use super::{
    runner_sync_policy as policy, runner_sync_signals as signals, runner_sync_url as sync_url,
};

pub(crate) const ERR_INVALID: &str = "native_runner_authority_invalid";
const ERR_SCHEMA: &str = "native_runner_authority_schema_mismatch";
pub(crate) const ERR_TOO_LARGE: &str = "native_runner_authority_request_too_large";
pub(crate) const ERR_RESPONSE_TOO_LARGE: &str = "native_runner_authority_response_too_large";
pub(crate) const ERR_KIND: &str = "native_runner_authority_unknown_kind";

/// Result of one kind: its payload, or a stable failure code.
pub(crate) type KindResult = Result<Value, &'static str>;

/// Digest of the canonical request, matching Python `_canonical_request_sha256`.
pub(crate) fn request_digest(request: &RunnerAuthorityRequestV1) -> Result<String, &'static str> {
    let material = serde_json::to_value(request).map_err(|_| ERR_INVALID)?;
    let mut canonical = Vec::with_capacity(4096);
    if write_canonical_json_with_limit(&material, &mut canonical, RUNNER_AUTHORITY_MAX_BYTES)
        .is_err()
    {
        return Err(if canonical.len() > RUNNER_AUTHORITY_MAX_BYTES {
            ERR_TOO_LARGE
        } else {
            ERR_INVALID
        });
    }
    if canonical.len() > RUNNER_AUTHORITY_MAX_BYTES {
        return Err(ERR_TOO_LARGE);
    }
    Ok(digest_bytes(&canonical))
}

pub(crate) fn dispatch(kind: &str, args: &Value) -> KindResult {
    match kind {
        "hook_launch_approval" => crate::hook_launch_approval::dispatch(args),
        "approval_wait_hint" => crate::blocked_request_mode::wait_hint_projection(args),
        "approval_link" => crate::approval_link::dispatch(args),
        "protect_approval_plan" => crate::protect_approval_plan::dispatch(args),
        "protect_guidance" => crate::protect_guidance::dispatch(args),
        "runtime_cloud_status" => crate::runtime_cloud_status::dispatch(args),
        "runtime_headline" => crate::runtime_headline::dispatch(args),
        "policy_delivery_status" => crate::policy_delivery_status::dispatch(args),
        "developer_inspection_authority" => {
            crate::developer_inspection_authority_op::dispatch(args)
        }
        "continuation_correlation" => {
            let id = args["request_id"].as_str().ok_or(ERR_INVALID)?;
            let correlation = crate::guard_store_outbox_identity::continuation_correlation(
                &args["request"],
                &args["operation_metadata"],
                id,
            )
            .ok_or(ERR_INVALID)?;
            Ok(serde_json::json!({"correlation_id":correlation}))
        }
        "continuation_validate_snapshot" => {
            let snapshot = crate::guard_store_outbox_identity::validated_continuation_snapshot(
                &args["snapshot"],
            );
            Ok(serde_json::json!({"snapshot":snapshot}))
        }
        "continuation_authority" => crate::continuation_authority_op::evaluate(args),
        "continuation_resolution_copy" => crate::continuation_resolution_copy::dispatch(args),
        "continuation_store_coordinate" => crate::continuation_authority_op::coordinate_store(args),
        "continuation_replay_plan" | "continuation_replay_source_plan" => {
            crate::continuation_authority_op::replay_plan(args)
        }
        "continuation_legacy_frozen_offer" => {
            crate::continuation_authority_op::legacy_frozen_offer(args)
        }
        "continuation_application" => crate::continuation_authority_op::application::project(args),
        "continuation_request_offer" => crate::continuation_authority_op::request_offer(args),
        "continuation_public_offer" => crate::continuation_authority_op::public::public_offer(args),
        "continuation_pending_claim" => {
            crate::continuation_authority_op::public::pending_claim(args)
        }
        "projection_approval"
        | "projection_receipt"
        | "projection_surfaces"
        | "projection_surfaces_batch"
        | "projection_artifact_surfaces" => crate::signal_projection_op::dispatch(kind, args),
        "decision_v2_decode"
        | "decision_enforcement_decode"
        | "decision_authoritative_decode"
        | "decision_artifact_decode"
        | "decision_legacy"
        | "decision_build" => crate::decision_authority_op::dispatch(kind, args),
        "cli_runtime_support" => crate::cli_runtime_support_op::dispatch(args),
        "extension_hint_shape" => crate::extension_hint_shape::dispatch(args),
        "mcp_output" => crate::mcp_output::dispatch(args),
        "memory_decision_receipt" => crate::memory_decision_receipt::dispatch(args),
        "cli_profiles" => crate::cli_profiles::dispatch(args),
        "catalog_provenance" => crate::catalog_provenance::dispatch(args),
        "evaluation_contract" => crate::evaluation_contract::dispatch(args),
        "evaluation_evidence_archive_layout" => crate::evaluation_evidence_archive::dispatch(args),
        "connector_regroup" => crate::connector_regroup::dispatch(args),
        "harness_adapter" => crate::harness_adapter::dispatch(args),
        "codex_hook_owners" => crate::harness_adapter::codex_owners(args),
        "codex_hook_file_integrity" => crate::codex_hook_file_integrity_op::dispatch(args),
        "hermes_install_plan" => crate::hermes_install_plan::dispatch(args),
        "harness_shim_refresh" => crate::harness_shim_refresh::dispatch(args),
        "cloud_actions_access" => crate::cloud_actions_access::dispatch(args),
        "oauth_token_claims" => crate::oauth_token_claims::dispatch(args),
        "mcp_policy_input" => crate::mcp_policy_input::dispatch(args),
        "mcp_tool_inventory" => crate::mcp_tool_inventory::dispatch(args),
        "approval_copy" => crate::approval_copy::dispatch(args),
        "access_graph_snapshot" => crate::access_graph_snapshot::dispatch(args),
        "memory_decision_event" => crate::memory_decision_event::dispatch(args),
        "workspace_assessment_build" | "workspace_assessment_fit" => {
            crate::workspace_assessment_sync::dispatch(kind, args)
        }
        "workspace_audit_sync" => crate::workspace_audit_sync::dispatch(args),
        "workspace_fix_verify" => crate::workspace_fix_verify::dispatch(args),
        "workspace_rule_findings" => crate::workspace_rule_findings::dispatch(args),
        "workspace_runtime_findings" => crate::workspace_runtime_findings::dispatch(args),
        "workspace_findings_carry" => crate::workspace_findings_carry::dispatch(args),
        "shell_request_authority" => crate::shell_request_authority_op::dispatch(args),
        "guard_product_copy" => crate::guard_product_copy::dispatch(args),
        "consumer_mode_contract" => crate::consumer_mode_contract::dispatch(args),
        "surface_server_handshake" => crate::surface_server_handshake::dispatch(args),
        "trust_attestation_shape" => crate::trust_attestation_shape::dispatch(args),
        "local_cli_recognize" => crate::local_cli_identify::recognize_dispatch(args),
        "network_status_build" => crate::network_status_build::dispatch(args),
        "business_review_page" => crate::business_review_page::dispatch(args),
        "mcp_registry_search" => crate::mcp_registry_search::dispatch(args),
        "mcp_registry_setup" => crate::mcp_registry_setup::dispatch(args),
        "connector_setup_rows" => crate::connector_setup_rows::dispatch(args),
        "connector_mcp_report" => crate::connector_setup_rows::mcp_report(args),
        "review_event_decode" => crate::review_event_decode::dispatch(args),
        "review_policy_memory_plan" => crate::review_policy_memory_plan::dispatch(args),
        "contained_denial_note" => crate::contained_denial_note::dispatch(args),
        "detector_authority" => detector::detector_authority(args),
        "detector_composition" => detector::detector_composition(args),
        "skill_content_risk" => detector::skill_content_risk(args),
        "current_authority_actions" => detector::current_authority_actions(args),
        "request_overrides" => detector::request_overrides(args),
        "claim_partition" => detector::claim_partition(args),
        "apply_detector_result" => evaluation::apply_detector_result(args),
        "preclaim_failure" => evaluation::preclaim_failure(args),
        "claim_context_failure" => evaluation::claim_context_failure(args),
        "receipt_evidence_merge" => evaluation::receipt_evidence_merge(args),
        "receipt_embedded_scripts" => crate::receipt_embedded_scripts::dispatch(args),
        "authority_signature" => signature::authority_signature(args),
        "authority_gate" => signature::authority_gate(args),
        "policy_shadow_mismatch" => signature::policy_shadow_mismatch(args),
        "policy_shadow_verdict" => crate::policy_shadow_verdict::dispatch(args),
        "policy_shadow_source" => crate::policy_shadow_source::dispatch(args),
        "sync_url" => sync_url::sync_url(args),
        "insights_share_payload" => crate::insights_share_payload::dispatch(args),
        "cloud_http_error" => super::runner_cloud_http_error::cloud_http_error(args),
        "network_check" => crate::network_protection::check_op(args),
        "pain_signal_batch" => signals::pain_signal_batch(args),
        "value_metrics" => signals::value_metrics(args),
        "completed_event_ids" => signals::completed_event_ids(args),
        "cloud_exceptions" => crate::runner_cloud_exceptions::cloud_exceptions(args),
        "runtime_session_payload" => crate::runner_runtime_session::runtime_session_payload(args),
        "stale_intel" => signals::stale_intel(args),
        "canonical_rollout" => policy::canonical_rollout(args),
        "downgrade_reference" => policy::downgrade_reference(args),
        "policy_simulation" => policy::policy_simulation(args),
        "paseo_providers" => crate::paseo_providers::dispatch(args),
        "remote_mcp_origins" => crate::remote_mcp_origins::dispatch(args),
        "cloud_scrub_texts" => privacy::cloud_scrub_texts(args),
        "cloud_review_event_display" => privacy::cloud_review_event_display(args),
        "cloud_sync_receipt_payloads" => receipt::cloud_sync_receipt_payloads(args),
        "cloud_request_payload" => snapshot::cloud_request_payload(args),
        "local_request_snapshot" => snapshot::local_request_snapshot(args),
        "supply_chain_audit_workspace_dir" => crate::supply_chain_audit_workspace::dispatch(args),
        "temporary_mcp_grant" => crate::temporary_mcp_grant::dispatch(args),
        "local_request_snapshot_items" => snapshot::local_request_snapshot_items(args),
        "package_manager_launch_path" => crate::package_manager_launch_path::dispatch(args),
        "oauth_package_firewall_entitlement" => {
            crate::oauth_package_firewall_entitlement::dispatch(args)
        }
        "oci_bundle_evidence" => oci::oci_bundle_evidence(args),
        "oci_evidence_verdict" => oci::oci_evidence_verdict(args),
        "oci_bundle_digest" => oci::oci_bundle_digest(args),
        "oci_bundle_plan" => oci::oci_bundle_plan(args),
        "isolation_provider" => crate::isolation_provider_registry::dispatch(args),
        "policy_authoring_examples" => crate::policy_examples_op::dispatch(args),
        "aibom_trust_claims" => crate::aibom_trust_claims::dispatch(args),
        "aibom_instruction_trust_claims" => crate::aibom_trust_claims::dispatch_instruction(args),
        "aibom_mcp_surface_trust_claims" => crate::aibom_trust_claims::dispatch_mcp_surface(args),
        "aibom_workspace_artifacts" => aibom::workspace_artifacts(args),
        "aibom_workspace_plan" => aibom::workspace_merge_plan(args),
        "aibom_codex_skills" => aibom::codex_skills(args),
        "aibom_mcp_metadata" => aibom::mcp_metadata(args),
        "aibom_primary_content" => crate::aibom_primary_content::dispatch(args),
        "inventory_export_redaction" => crate::inventory_export_redaction::dispatch(args),
        "package_command_redaction" => crate::package_command_redaction::dispatch(args),
        "zcode_detect" => zcode_detect::detect(args),
        "zcode_hook_settings" => zcode_hook_surface::dispatch(args),
        "hermes_detect" => hermes_detect::detect(args),
        "pi_detect" => pi_detect::detect(args),
        "cline_plugin_render" => cline_plugin_render::render(args),
        "cline_hook_files" => cline_hook_files::dispatch(args),
        "cline_paths" => cline_paths::dispatch(args),
        "cline_install_plan" => cline_install_plan::dispatch(args),
        "pi_extension_render" => pi_extension_render::render(args),
        "codex_detect" => codex_detect::detect(args),
        "codex_host_inventory" => crate::codex_host_inventory::dispatch(args),
        "codex_install_plan" => crate::codex_install_plan::dispatch(args),
        "package_script_memory" => crate::package_script_memory::dispatch(args),
        "cloud_review_ack" => crate::cloud_review_ack::dispatch(args),
        "cloud_review_batch" => crate::cloud_review_batch::dispatch(args),
        "copilot_detect" => copilot_detect::detect(args),
        "copilot_hook_config" => copilot_hook_config::dispatch(args),
        "copilot_lifecycle_state" => copilot_lifecycle_state::dispatch(args),
        "copilot_mcp_plan" => copilot_mcp_plan::plan(args),
        "claude_code_detect" => claude_code_detect::detect(args),
        "claude_hook_config" => claude_hook_config::dispatch(args),
        "cline_detect" => cline_detect::detect(args),
        "gemini_detect" => gemini_detect::detect(args),
        "antigravity_detect" => antigravity_detect::detect(args),
        "devin_detect" => devin_detect::detect(args),
        "devin_jsonc" => devin_jsonc::document(args),
        "harness_attribution" => crate::harness_attribution::dispatch(args),
        "harness_hook_settings" => harness_hook_settings::dispatch(args),
        "harness_settings_file" => harness_settings_file::dispatch(args),
        "harness_contract_registry" => crate::harness_contract_registry::dispatch(args),
        "harness_diagnostics" => crate::harness_diagnostics::dispatch(args),
        "hook_failure" => crate::hook_failure_op::dispatch(args),
        "harness_setup_contract" => crate::harness_setup_contract::dispatch(args),
        "harness_setup_preview" => crate::harness_setup_contract::dispatch_preview(args),
        "harness_mcp_discovery" => crate::harness_mcp_discovery::dispatch(args),
        "hook_python_identity" => crate::hook_python_identity::dispatch(args),
        "isolated_hook_python" => crate::harness_adapter::isolated_python(args),
        "transition_files" => crate::transition_files::dispatch(args),
        "command_probe" => crate::command_probe::dispatch(args),
        "desktop_hook_proxy" => crate::desktop_hook_proxy::dispatch(args),
        "codex_toml_read" => crate::codex_toml_read::dispatch(args),
        "codex_toml_render" => crate::codex_toml_render::dispatch(args),
        "hermes_hook_config" => crate::hermes_hook_config::dispatch(args),
        "opencode_command_replace" => crate::opencode_command_replace::dispatch(args),
        "local_cli_change_request" => crate::local_cli_change_request::dispatch(args),
        "omp_code_mode" => crate::omp_code_mode::dispatch(args),
        "user_command_lookup" => crate::user_command_lookup::dispatch(args),
        "local_cli_script_source" => crate::local_cli_script_source::dispatch(args),
        "local_mcp_probe" => crate::local_mcp_probe::dispatch(args),
        "local_identity" => crate::local_identity::dispatch(args),
        "hook_approval_wait" => crate::hook_approval_wait::dispatch(args),
        "approval_browser_surface" => crate::approval_browser_surface::dispatch(args),
        "grok_detect" => grok_detect::detect(args),
        "grok_legacy_settings" => grok_legacy_settings::dispatch(args),
        "grok_user_config" => grok_user_config_op::dispatch(args),
        "kimi_detect" => kimi_detect::detect(args),
        "kimi_hook_config" => kimi_hook_config::dispatch(args),
        "qoder_detect" => qoder_detect::detect(args),
        "qoder_hook_config" => qoder_hook_config::dispatch(args),
        "muse_detect" => muse_detect::detect(args),
        "openclaw_detect" => openclaw_detect::detect(args),
        "cursor_detect" => cursor_detect::detect(args),
        "codex_remote_launch" => codex_remote_launch::dispatch(args),
        "cursor_hook_config" => cursor_hook_config::dispatch(args),
        "cursor_editor_plan" => cursor_editor_plan::plan(args),
        "cursor_hook_script" => cursor_hook_script::dispatch(args),
        "fleet_inventory_rows"
        | "fleet_extension_rows"
        | "fleet_inventory_items"
        | "fleet_posture_build"
        | "fleet_aibom_rows"
        | "fleet_policy_section"
        | "fleet_runtime_posture" => crate::fleet_posture_inventory::dispatch(kind, args),
        "cursor_hook_state" => cursor_hook_state::dispatch(args),
        "harness_backup_restore" => harness_backup_restore::dispatch(args),
        "opencode_detect" => opencode_detect::detect(args),
        "opencode_plugin_render" => opencode_plugin_render::render(args),
        "opencode_config_normalize" => opencode_config_normalize::dispatch(args),
        "opencode_install_plan" => opencode_install_plan::dispatch(args),
        _ => Err(ERR_KIND),
    }
}

/// Project continuation fields in the pinned client before discovery, including
/// transient evidence for a pending claim. Store and delivery calls stay resident.
pub(crate) fn client_identity(
    state_base: &std::path::Path,
    payload: &[u8],
) -> Option<Result<Vec<u8>, String>> {
    let wire = std::str::from_utf8(payload).ok()?;
    if !wire.contains("continuation_correlation")
        && !wire.contains("continuation_validate_snapshot")
        && !wire.contains("continuation_public_offer")
        && !wire.contains("continuation_pending_claim")
        && !wire.contains("continuation_application")
        && !wire.contains("continuation_legacy_frozen_offer")
    {
        return None;
    }
    let mut envelope = crate::strict_json_value(payload).ok()?;
    if envelope["operation"] != "runner_authority" {
        return None;
    }
    let request: RunnerAuthorityRequestV1 =
        serde_json::from_value(envelope.get_mut("request")?.take()).ok()?;
    if !matches!(
        request.kind.as_str(),
        "continuation_correlation"
            | "continuation_validate_snapshot"
            | "continuation_public_offer"
            | "continuation_pending_claim"
            | "continuation_application"
            | "continuation_legacy_frozen_offer"
    ) {
        return None;
    }
    let home = std::path::Path::new(&request.guard_home);
    let same_home = state_base.parent().is_some_and(|expected| {
        home == expected
            || matches!((home.canonicalize(), expected.canonicalize()), (Ok(a), Ok(b)) if a == b)
    });
    if !home.is_absolute() || !same_home {
        return Some(Err(ERR_INVALID.to_owned()));
    }
    Some(evaluate_runner_authority(&request))
}

fn evaluate(request: &RunnerAuthorityRequestV1) -> KindResult {
    if request.schema != RUNNER_AUTHORITY_REQUEST_SCHEMA {
        return Err(ERR_SCHEMA);
    }
    if request.guard_home.is_empty() {
        return Err(ERR_INVALID);
    }
    match request.kind.as_str() {
        // Kinds that write under the Guard home take the home the resident
        // verified for this request, never one from their arguments.
        "package_firewall_refresh_claim" => {
            crate::package_firewall_refresh::dispatch(&request.args, &request.guard_home)
        }
        // The OpenCode launch overlay is read from that verified home too.
        "opencode_launch" => opencode_launch::dispatch(&request.args, &request.guard_home),
        // Dashboard reconnect proofs use that home's discovery key and store.
        "dashboard_reconnect" => {
            crate::dashboard_reconnect::dispatch(&request.args, &request.guard_home)
        }
        "review_target" => {
            crate::native_review_link::review_target(&request.args, &request.guard_home)
        }
        // The saved Cloud actions check lives in that home.
        "cloud_actions_status" => {
            crate::cloud_actions_status::dispatch(&request.args, &request.guard_home)
        }
        // The usage meter keeps how far it read each record in that home.
        "context_usage" => crate::context_usage_meter::dispatch(&request.args, &request.guard_home),
        "browser_route_status" => route_status::dispatch(&request.args, &request.guard_home),
        // The Codex config switches take the Codex install lock as that home's owner.
        "codex_config" => crate::codex_config_switch::dispatch(&request.args, &request.guard_home),
        // The detector debug trace is written under that home.
        "detector_debug_trace" => {
            detector::trace::detector_debug_trace(&request.args, &request.guard_home)
        }
        "codex_live_hook_target" => {
            crate::codex_request_resume_live::dispatch_target(&request.args, &request.guard_home)
        }
        "continuation_offer_target" => crate::codex_request_resume_live::dispatch_offer_target(
            &request.args,
            &request.guard_home,
        ),
        "continuation_store_begin" => {
            crate::continuation_store::admission::dispatch(&request.args, &request.guard_home)
        }
        "continuation_store_finalize" => {
            crate::continuation_store::finalize_current(&request.args, &request.guard_home)
        }
        _ => crate::guard_store_fleet_prepared_v3::dispatch_or_finish(request),
    }
}

pub(crate) fn evaluate_runner_authority(
    request: &RunnerAuthorityRequestV1,
) -> Result<Vec<u8>, String> {
    evaluate_runner_authority_with_encoder(request, crate::encode_response)
}

fn evaluate_runner_authority_with_encoder(
    request: &RunnerAuthorityRequestV1,
    encode: impl Fn(&RunnerAuthorityResultV1) -> Result<Vec<u8>, String>,
) -> Result<Vec<u8>, String> {
    // Digest/size failures are this op's own typed error result, not a
    // transport error (which the resident would redact to invalid-json).
    let request_sha256 = match request_digest(request) {
        Ok(digest) => digest,
        Err(code) => {
            return encode(&RunnerAuthorityResultV1 {
                schema: RUNNER_AUTHORITY_RESULT_SCHEMA.to_owned(),
                request_id: request.request_id.clone(),
                request_sha256: String::new(),
                status: "error".to_owned(),
                code: code.to_owned(),
                payload: None,
            });
        }
    };
    let (status, code, payload) = match evaluate(request) {
        Ok(payload) => ("ok".to_owned(), "ok".to_owned(), Some(payload)),
        Err(code) => ("error".to_owned(), code.to_owned(), None),
    };
    let encoded = encode(&RunnerAuthorityResultV1 {
        schema: RUNNER_AUTHORITY_RESULT_SCHEMA.to_owned(),
        request_id: request.request_id.clone(),
        request_sha256: request_sha256.clone(),
        status,
        code,
        payload,
    });
    // The request bound (4 MiB) is wider than the resident response bound
    // (2 MiB). A result past that bound is this op's own typed refusal, never
    // a bare transport error and never a partial answer.
    match encoded {
        Err(reason) if reason == "native_response_too_large" => encode(&RunnerAuthorityResultV1 {
            schema: RUNNER_AUTHORITY_RESULT_SCHEMA.to_owned(),
            request_id: request.request_id.clone(),
            request_sha256,
            status: "error".to_owned(),
            code: ERR_RESPONSE_TOO_LARGE.to_owned(),
            payload: None,
        }),
        other => other,
    }
}

#[cfg(test)]
#[path = "runner_authority_op_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "runner_sync_tests.rs"]
mod sync_tests;
