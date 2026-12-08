#![forbid(unsafe_code)]

use crate::hook_decision_containment_route::edge_route;
use crate::native_hook_receipt::{
    receipt_from_post_tool, receipt_from_pre_tool, NativeReceiptIdentity,
};
use crate::policy_enforcement::AdmittedPolicySnapshot;
use guard_contracts::{
    GuardHookEdgeResultV2, GuardHookEnvelopeV2, GuardHookPayloadKindV2, HookOutputSummaryV1,
    HookSourceFileRefV1, NativeHookRequestV1, PreToolResultV1, GUARD_HOOK_EDGE_RESULT_V2_SCHEMA,
    GUARD_HOOK_ENVELOPE_V2_SCHEMA, MAX_NATIVE_REQUEST_BYTES, NATIVE_PROTOCOL_VERSION,
};
use guard_hook_core::review_post_tool;
use serde_json::Value;
use std::time::Instant;

#[path = "edge_identity.rs"]
mod edge_identity;
use edge_identity::{
    canonical_identity_digest, request_id_is_safe, request_payload_identity, MAX_EVENT_BYTES,
    MAX_HARNESS_BYTES, MAX_PATH_BYTES,
};
pub(crate) use edge_identity::{
    policy_generation_matches, review_anchor_digest, session_identity_keys, stable_policy_identity,
    REQUEST_BINDING_FEATURE,
};
#[path = "edge_containment.rs"]
mod edge_containment;
#[path = "edge_local_cli.rs"]
mod edge_local_cli;
#[path = "edge_pre_tool_chain.rs"]
mod pre_tool_chain;
use pre_tool_chain::evaluate_pre_tool_chain;
#[path = "edge_result_check.rs"]
mod edge_result_check;
pub(crate) use edge_result_check::standalone_receipt;
#[path = "edge_snapshot.rs"]
mod edge_snapshot;
pub(crate) use edge_snapshot::evaluate_envelope_with_snapshot;
#[path = "edge_cursor_probe.rs"]
mod cursor_probe;
pub(crate) use cursor_probe::evaluate_cursor_probe;

/// Bind the exact validated tool intent without policy-generation identity.
/// Policy evaluation remains bound by `request_identity`; this commitment is
/// the stable action/source input a native review's retry binding anchors to.
/// `home_dir` is bound because path resolution (`~`, dotfiles) depends on it.
pub(crate) fn execution_intent_digest(envelope: &GuardHookEnvelopeV2) -> Result<String, String> {
    let harness = canonical_harness(&envelope.harness)?;
    let event = authoritative_event(envelope)?;
    let payload = request_payload_identity(&envelope.raw_payload, &harness, &event)?;
    let mut value = serde_json::json!({
        "schema": "guard-native-execution-intent.v2",
        "version": 2,
        "event": event,
        "harness": harness,
        "payload": payload,
        "source": {
            "cwd": envelope.source.cwd,
            "home_dir": envelope.source.home_dir,
        },
    });
    if let Some(context) = &envelope.source.execution_environment {
        value["source"]["execution_environment"] = serde_json::to_value(context)
            .map_err(|_| "native_hook_execution_intent_digest_failed")?;
    }
    canonical_identity_digest(&value, "native_hook_execution_intent_digest_failed")
}

/// Derive a stable opaque identity when the harness omitted a request ID.
/// The digest covers semantic request inputs only. Transport deadlines,
/// object field order, and event-alias spelling are deliberately excluded.
/// Raw request material stays in the resident, never in an approval result.
pub(crate) fn request_identity(envelope: &GuardHookEnvelopeV2) -> Result<(String, String), String> {
    let harness = canonical_harness(&envelope.harness)?;
    let event = authoritative_event(envelope)?;
    let payload = request_payload_identity(&envelope.raw_payload, &harness, &event)?;
    let source = request_source(envelope, "native_hook_request_digest_failed")?;
    let value = serde_json::json!({
        "schema": "guard-native-request-identity.v3",
        "version": 3,
        "event": event,
        "harness": harness,
        "payload": payload,
        "policy": stable_policy_identity(&envelope.policy_snapshot, envelope.policy_generation),
        "source": source,
    });
    let digest = canonical_identity_digest(&value, "native_hook_request_digest_failed")?;
    let probe_request_id =
        crate::transition_hook_observation::probe_request_id(&envelope.raw_payload);
    let request_id = match envelope.request_id.as_deref() {
        Some(value) if request_id_is_safe(value) => {
            if probe_request_id.is_some_and(|probe| probe != value) {
                return Err("native_hook_request_id_probe_mismatch".to_owned());
            }
            value.to_owned()
        }
        Some(_) => return Err("native_hook_request_id_invalid".to_owned()),
        None => probe_request_id
            .map(str::to_owned)
            .unwrap_or_else(|| format!("sha256:{digest}")),
    };
    Ok((request_id, digest))
}

/// Full request source. `execution_intent_digest` is narrower, so commitments
/// to the guard home, home directory, or source-ref flag use this instead.
fn request_source(envelope: &GuardHookEnvelopeV2, error: &str) -> Result<Value, String> {
    let mut source = serde_json::json!({
        "cwd": envelope.source.cwd,
        "guard_home": envelope.source.guard_home,
        "home_dir": envelope.source.home_dir,
        "source_ref_external_allowed": envelope.source.source_ref_external_allowed,
    });
    if let Some(context) = &envelope.source.execution_environment {
        source["execution_environment"] =
            serde_json::to_value(context).map_err(|_| error.to_owned())?;
    }
    Ok(source)
}

fn bounded_nonempty(value: &str, maximum: usize, code: &str) -> Result<(), String> {
    if value.trim().is_empty() || value.len() > maximum {
        return Err(code.to_owned());
    }
    Ok(())
}

fn canonical_harness(value: &str) -> Result<String, String> {
    bounded_nonempty(value, MAX_HARNESS_BYTES, "native_hook_harness_invalid")?;
    let normalized = value.trim().to_ascii_lowercase().replace('_', "-");
    let canonical = match normalized.as_str() {
        "claude" => "claude-code",
        "cline-cli" | "cline-vscode" => "cline",
        "kimi-code" | "kimi-cli" => "kimi",
        "grok-build" | "grok-build-cli" | "xai-grok" => "grok",
        "pi-agent" | "pi-coding-agent" => "pi",
        "oh-my-pi" => "omp",
        "zai" | "z-code" | "zai-zcode" => "zcode",
        "devin-cli" | "cognition-devin" => "devin",
        "muse-code" => "muse",
        "qoder-cli" | "qodercli" => "qoder",
        _ => normalized.as_str(),
    };
    if !canonical
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err("native_hook_harness_invalid".to_owned());
    }
    if !matches!(
        canonical,
        "antigravity"
            | "claude-code"
            | "cline"
            | "codex"
            | "copilot"
            | "cursor"
            | "devin"
            | "gemini"
            | "grok"
            | "hermes"
            | "kimi"
            | "muse"
            | "omp"
            | "openclaw"
            | "opencode"
            | "pi"
            | "qoder"
            | "zcode"
    ) {
        return Err("native_hook_harness_unsupported".to_owned());
    }
    Ok(canonical.to_owned())
}

pub(crate) fn canonical_event(value: &str) -> Result<String, String> {
    bounded_nonempty(value, MAX_EVENT_BYTES, "native_hook_event_invalid")?;
    let compact = value.trim().to_ascii_lowercase().replace(['_', '-'], "");
    match compact.as_str() {
        // Hermes names its hooks `pre_tool_call` and `post_tool_call`.
        "pretool" | "pretooluse" | "pretoolcall" => Ok("PreToolUse".to_owned()),
        "beforeshellexecution" | "beforereadfile" | "beforewritefile" | "beforemcpexecution" => {
            Ok("PreToolUse".to_owned())
        }
        "posttool" | "posttooluse" | "posttoolcall" => Ok("PostToolUse".to_owned()),
        "aftershellexecution" | "afterreadfile" | "afterwritefile" | "aftermcpexecution" => {
            Ok("PostToolUse".to_owned())
        }
        "prompt" | "userpromptsubmit" | "userpromptsubmitted" => Ok("UserPromptSubmit".to_owned()),
        "permissionrequest" => Ok("PermissionRequest".to_owned()),
        _ => Err("native_hook_event_unsupported".to_owned()),
    }
}

fn payload_event(payload: &Value) -> Result<Option<String>, String> {
    let Some(record) = payload.as_object() else {
        return Err("native_hook_payload_invalid".to_owned());
    };
    let mut extracted: Option<String> = None;
    for key in [
        "event",
        "eventName",
        "hook_event_name",
        "hookEventName",
        "hook_name",
        "hookName",
    ] {
        if let Some(value) = record.get(key) {
            let raw = value
                .as_str()
                .ok_or_else(|| "native_hook_event_invalid".to_owned())?;
            let candidate = canonical_event(raw)?;
            if extracted.as_ref().is_some_and(|event| event != &candidate) {
                return Err("native_hook_event_mismatch".to_owned());
            }
            extracted = Some(candidate);
        }
    }
    Ok(extracted)
}

fn authoritative_event(envelope: &GuardHookEnvelopeV2) -> Result<String, String> {
    let declared = canonical_event(&envelope.event)?;
    if let Some(extracted) = payload_event(&envelope.raw_payload)? {
        if extracted != declared {
            return Err("native_hook_event_mismatch".to_owned());
        }
        return Ok(extracted);
    }
    Ok(declared)
}

pub(crate) fn payload_kind(payload: &Value) -> Result<GuardHookPayloadKindV2, String> {
    let Some(record) = payload.as_object() else {
        return Err("native_hook_payload_invalid".to_owned());
    };
    if let Some(reference) = record.get("guard_payload_ref") {
        if !reference.is_object() {
            return Err("native_hook_payload_ref_invalid".to_owned());
        }
        return Ok(GuardHookPayloadKindV2::EncryptedPayloadRef);
    }
    if let Some(reference) = record.get("guard_source_ref") {
        serde_json::from_value::<HookSourceFileRefV1>(reference.clone())
            .map_err(|_| "native_hook_source_ref_invalid".to_owned())?;
        return Ok(GuardHookPayloadKindV2::SourceFileRef);
    }
    if let Some(summary) = record.get("tool_response_summary") {
        serde_json::from_value::<HookOutputSummaryV1>(summary.clone())
            .map_err(|_| "native_hook_output_summary_invalid".to_owned())?;
    }
    Ok(GuardHookPayloadKindV2::Inline)
}

fn validate_envelope_shape(envelope: &GuardHookEnvelopeV2) -> Result<(), String> {
    if envelope.schema != GUARD_HOOK_ENVELOPE_V2_SCHEMA {
        return Err("native_hook_envelope_schema_mismatch".to_owned());
    }
    if envelope.policy_generation == 0 {
        return Err("native_hook_policy_generation_invalid".to_owned());
    }
    if !policy_generation_matches(&envelope.policy_snapshot, envelope.policy_generation) {
        return Err("native_hook_policy_generation_mismatch".to_owned());
    }
    let encoded = serde_json::to_vec(envelope)
        .map_err(|_| "native_hook_request_bounds_exceeded".to_owned())?;
    if encoded.len() > MAX_NATIVE_REQUEST_BYTES {
        return Err("native_hook_request_bounds_exceeded".to_owned());
    }
    // Optional lookup context is bounded by the whole-envelope transport cap.
    // Its tighter Git-specific limits are checked by git_config before quiet
    // admission; oversized environments must not reject unrelated file hooks.
    let _ = request_identity(envelope)?;
    for path in [
        envelope.source.cwd.as_deref(),
        Some(envelope.source.home_dir.as_str()),
        Some(envelope.source.guard_home.as_str()),
    ]
    .into_iter()
    .flatten()
    {
        bounded_nonempty(path, MAX_PATH_BYTES, "native_hook_source_metadata_invalid")?;
    }
    Ok(())
}

/// `lease` is held until the verdict and its evidence are settled, and
/// released before any prompt context lookup waits on CIGAR.
fn evaluate_validated_envelope<Lease>(
    envelope: GuardHookEnvelopeV2,
    policy_snapshot: Option<&AdmittedPolicySnapshot>,
    origin_store: Option<&crate::policy_store::PolicySnapshotStore>,
    lease: Lease,
    deliver_pretool_handoff: bool,
) -> Result<Vec<u8>, String> {
    let started = Instant::now();
    let harness = canonical_harness(&envelope.harness)?;
    let event_name = authoritative_event(&envelope)?;
    let kind = payload_kind(&envelope.raw_payload)?;
    let (request_id, request_digest) = request_identity(&envelope)?;
    let intent_digest = execution_intent_digest(&envelope)?;
    let anchor_digest = review_anchor_digest(
        &envelope,
        policy_snapshot.map(AdmittedPolicySnapshot::snapshot),
    )?;
    let receipt_identity = NativeReceiptIdentity {
        request_id: &request_id,
        request_digest: &request_digest,
        execution_intent_digest: Some(&intent_digest),
        review_anchor_digest: Some(&anchor_digest),
    };
    if kind == GuardHookPayloadKindV2::EncryptedPayloadRef {
        return Err("native_hook_encrypted_payload_unsupported".to_owned());
    }
    let (mut result, mut receipt) = match event_name.as_str() {
        "PreToolUse" | "UserPromptSubmit" => {
            let evaluated =
                evaluate_pre_tool_chain(&envelope, &harness, &event_name, policy_snapshot)?;
            let call = (event_name.as_str(), harness.as_str());
            let evaluated =
                crate::edge_session_cascade::apply(&envelope, policy_snapshot, call, evaluated);
            let value = serde_json::to_value(evaluated)
                .map_err(|_| "native_hook_edge_response_invalid".to_owned())?;
            edge_result_check::validate_pre_tool_result(&value)?;
            let typed = serde_json::from_value::<PreToolResultV1>(value.clone())
                .map_err(|_| "native_hook_pre_tool_result_invalid".to_owned())?;
            let receipt = receipt_from_pre_tool(
                &envelope,
                policy_snapshot.map(AdmittedPolicySnapshot::snapshot),
                &receipt_identity,
                &harness,
                &kind,
                &typed,
            )?;
            (value, receipt)
        }
        "PostToolUse" => {
            let request = NativeHookRequestV1 {
                protocol_version: NATIVE_PROTOCOL_VERSION,
                request_id: envelope.request_id.clone(),
                harness: harness.clone(),
                event_name: event_name.clone(),
                payload: envelope.raw_payload.clone(),
                cwd: envelope.source.cwd.clone(),
                home_dir: envelope.source.home_dir.clone(),
                guard_home: envelope.source.guard_home.clone(),
                source_ref_external_allowed: envelope.source.source_ref_external_allowed,
                // Keep the intrinsic result intact. The authenticated policy join below owns
                // observe-mode semantics and suppresses only policy-only escalation; passing
                // observe here would erase a native source/content block before that join runs.
                observe_mode: false,
                deadline_budget_ms: envelope.deadline_budget_ms,
            };
            let native = review_post_tool(&request);
            let mut evaluated = if let Some(snapshot) = policy_snapshot {
                crate::policy_enforcement::apply_post_tool_policy_for_hook(
                    snapshot,
                    &request,
                    kind.clone(),
                    native,
                    origin_store,
                    envelope.recording_only,
                    envelope.source.execution_environment.as_ref(),
                )?
            } else {
                native
            };
            // Settle "may the model read this" once, after the policy join ran.
            evaluated.seal_output_mask();
            crate::edge_post_tool_delivery::settle(&harness, &mut evaluated);
            let receipt = receipt_from_post_tool(
                &envelope,
                policy_snapshot.map(AdmittedPolicySnapshot::snapshot),
                &receipt_identity,
                &harness,
                &kind,
                &evaluated,
            )?;
            let value = serde_json::to_value(evaluated)
                .map_err(|_| "native_hook_edge_response_invalid".to_owned())?;
            (value, receipt)
        }
        _ => return Err("native_hook_event_unsupported".to_owned()),
    };
    if let Some(store) = origin_store {
        crate::policy_store::native_review_origin::authenticate(store, &mut receipt)?;
        crate::context_assistance_notifications::notify_hook(&envelope, &receipt, &result);
    }
    if event_name == "PreToolUse" {
        crate::command_policy_repair::apply_at_edge(&mut result, policy_snapshot, &envelope.source);
    }
    let guard_home = origin_store.map(crate::policy_store::PolicySnapshotStore::guard_home);
    let (local_cli_rule, review_evidence) = crate::edge_review_evidence::beside(
        &envelope,
        &harness,
        &event_name,
        &result,
        &receipt,
        guard_home,
        || {
            let step = |payload: &Value, budget_ms: u64| {
                pre_tool_chain::step(
                    &envelope,
                    &harness,
                    &event_name,
                    policy_snapshot,
                    payload,
                    budget_ms,
                )
            };
            edge_local_cli::settle(&envelope, &harness, &event_name, &result, &step)
        },
    );
    drop(lease);
    let result_object = result
        .as_object()
        .ok_or_else(|| "native_hook_pre_tool_result_invalid".to_owned())?;
    let recording_only =
        envelope.recording_only || result_object.get("observe_mode") == Some(&Value::Bool(true));
    let requires_approval = edge_result_check::requires_approval(&event_name, result_object);
    let recording_only_response =
        edge_result_check::recording_only_response(&event_name, recording_only, result_object);
    let local_cli_rule = local_cli_rule?;
    let local_cli_rule_blocked = local_cli_rule.as_ref().map(|rule| rule.blocked);
    let harness_response = local_cli_rule
        .as_ref()
        .filter(|rule| rule.blocked)
        .map(|rule| rule.harness_response.clone())
        .or_else(|| {
            crate::context_assistance_prompt::harness_response(
                &envelope,
                &harness,
                &event_name,
                &result,
                origin_store,
                started,
            )
        });
    let receipt_value = serde_json::to_value(&receipt)
        .map_err(|_| "native_hook_edge_response_invalid".to_owned())?;
    let mut edge = GuardHookEdgeResultV2 {
        exact_command_block: None,
        review_evidence,
        // Every edge carries its route so no hook asks again; only PreToolUse is routed.
        containment_route: Some(edge_route(&event_name, &result, recording_only)),
        containment_rewrite: None,
        local_cli_rule,
        receipt_recorded: false,
        activity_recorded: false,
        transition_hook_observation: crate::transition_hook_observation::observe(
            &envelope.raw_payload,
            &receipt_value,
        ),
        schema: GUARD_HOOK_EDGE_RESULT_V2_SCHEMA.to_owned(),
        authority: "rust".to_owned(),
        request_id: Some(request_id),
        harness,
        event_name,
        payload_kind: kind,
        result,
        requires_approval,
        recording_only_response,
        local_cli_rule_blocked,
        harness_response,
        receipt,
    };
    edge_local_cli::attach_exact_command_block(&envelope, &mut edge);
    edge_result_check::check(&edge)?;
    // After the check, so a refused edge leaves no sink snapshot behind.
    edge_containment::attach(&envelope, &mut edge);
    if deliver_pretool_handoff && edge.event_name == "PreToolUse" {
        if let (Some(store), Some(reply)) = (origin_store, edge.harness_response.as_mut()) {
            let cwd = envelope
                .source
                .cwd
                .as_deref()
                .or_else(|| envelope.raw_payload.get("cwd").and_then(Value::as_str));
            crate::context_assistance_prompt::deliver_pretool_handoff(
                reply,
                &envelope.raw_payload,
                &edge.harness,
                store,
                cwd,
                envelope.recording_only,
            );
        }
    }
    crate::edge_receipt::encode(&envelope, origin_store, edge, started)
}

/// Evaluate a resident hook envelope against the already-installed in-memory
/// policy snapshot. No request can install, replace, or downgrade policy.
pub(crate) fn evaluate_envelope_with_store(
    envelope: GuardHookEnvelopeV2,
    policy_store: &crate::policy_store::PolicySnapshotStore,
) -> Result<Vec<u8>, String> {
    evaluate_envelope_with_store_mode(envelope, policy_store, true)
}

/// Like [`evaluate_envelope_with_store`], leaving any staged PreToolUse CIGAR
/// handoff to the caller (`hook_direct`) so it runs only after final overrides
/// and evidence checks succeed.
pub(crate) fn evaluate_envelope_with_store_deferred_handoff(
    envelope: GuardHookEnvelopeV2,
    policy_store: &crate::policy_store::PolicySnapshotStore,
) -> Result<Vec<u8>, String> {
    evaluate_envelope_with_store_mode(envelope, policy_store, false)
}

fn evaluate_envelope_with_store_mode(
    envelope: GuardHookEnvelopeV2,
    policy_store: &crate::policy_store::PolicySnapshotStore,
    deliver_pretool_handoff: bool,
) -> Result<Vec<u8>, String> {
    validate_envelope_shape(&envelope)?;
    let snapshot = policy_store.validate_request_snapshot(
        &envelope.policy_snapshot,
        &envelope.source.guard_home,
        envelope.policy_generation,
    )?;
    let lease = policy_store.command_authority_lease(snapshot.snapshot())?;
    evaluate_validated_envelope(
        envelope,
        Some(snapshot.as_ref()),
        Some(policy_store),
        lease,
        deliver_pretool_handoff,
    )
}

#[cfg(test)]
#[path = "edge_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "edge_request_binding_tests.rs"]
mod request_binding_tests;
