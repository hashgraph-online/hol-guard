//! Observe native enforcement against the candidate's acknowledged policy.

use std::path::Path;
use std::time::{Duration, Instant};

use guard_contracts::{
    GuardExecutionEnvironmentV1, GuardHookEnvelopeV2, GuardHookSourceMetadataV2,
    GUARD_HOOK_ENVELOPE_V2_SCHEMA,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::policy_store::PolicySnapshotStore;
use crate::resident_protocol::encode_response;

pub(crate) const FEATURE: &str = "hook-protection-admission-v1";
pub(crate) const MAX_BUDGET_MS: u64 = 25_000;
pub(crate) const RESULT_SCHEMA: &str = "guard-hook-protection-admission-result.v1";
const DEADLINE: &str = "admission_deadline_expired";
const POLICY: &str = "admission_policy_mismatch";
const PROTECTION: &str = "admission_protection_failed";
const HARNESS: &str = "claude-code";
const EVENT: &str = "PreToolUse";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) guard_home: String,
    request_id: String,
    home_dir: String,
    workspace: String,
    expected_runtime: String,
    snapshot: Snapshot,
    execution_environment: Option<GuardExecutionEnvironmentV1>,
    budget_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    generation: Value,
    policy_digest: Value,
    runtime_identity: Value,
    mode: Value,
}

impl Snapshot {
    fn validated_generation(&self, expected_runtime: &str) -> Result<u64, &'static str> {
        let generation = self.generation.as_u64().filter(|value| *value > 0);
        let digest = self
            .policy_digest
            .as_str()
            .is_some_and(|digest| is_hex(digest, 64));
        if self.mode != "enforce" || !digest || self.runtime_identity != expected_runtime {
            return Err(POLICY);
        }
        generation.ok_or(POLICY)
    }
}

pub(crate) fn evaluate(request: Request, store: &PolicySnapshotStore) -> Result<Vec<u8>, String> {
    if !is_hex(&request.request_id, 32) {
        return Err(PROTECTION.to_owned());
    }
    let deadline = Instant::now() + Duration::from_millis(request.budget_ms.min(MAX_BUDGET_MS));
    let result = match observe(&request, deadline, store) {
        Ok(result) => result,
        Err(error) => json!({ "error": error }),
    };
    encode_response(&json!({
        "schema": RESULT_SCHEMA,
        "request_id": request.request_id,
        "result": result,
    }))
}

fn observe(
    request: &Request,
    deadline: Instant,
    store: &PolicySnapshotStore,
) -> Result<Value, &'static str> {
    remaining_ms(deadline)?;
    let generation = request
        .snapshot
        .validated_generation(&request.expected_runtime)?;
    if !Path::new(&request.home_dir).is_absolute() || !Path::new(&request.workspace).is_absolute() {
        return Err(PROTECTION);
    }
    let source = GuardHookSourceMetadataV2 {
        cwd: Some(request.workspace.clone()),
        home_dir: request.home_dir.clone(),
        guard_home: request.guard_home.clone(),
        source_ref_external_allowed: false,
        execution_environment: request.execution_environment.clone(),
    };
    let binding = json!({
        "generation": generation,
        "policy_digest": request.snapshot.policy_digest,
        "runtime_identity": request.snapshot.runtime_identity,
    });
    let probe = |command: &str, decision: &str| -> Result<Value, &'static str> {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| PROTECTION)?;
        let request_id = format!("transition-admission-{}", hex::encode(random));
        let envelope = GuardHookEnvelopeV2 {
            schema: GUARD_HOOK_ENVELOPE_V2_SCHEMA.to_owned(),
            request_id: Some(request_id.clone()),
            harness: HARNESS.to_owned(),
            event: EVENT.to_owned(),
            raw_payload: json!({
                "hook_event_name": EVENT,
                "tool_name": "Bash",
                "tool_input": {"command": command},
            }),
            deadline_budget_ms: Some(remaining_ms(deadline)?.min(9_000)),
            policy_generation: generation,
            policy_snapshot: binding.clone(),
            source: source.clone(),
            recording_only: false,
            local_cli_rules: None,
            observe_local_cli: false,
            record_receipt: false,
            record_activity: false,
            post_tool_evidence_ack: false,
            record_pre_tool_activity: false,
            structured_output_config: None,
            containment_sink: None,
        };
        let reply = crate::edge::evaluate_envelope_with_store(envelope, store);
        remaining_ms(deadline)?;
        let edge: Value =
            serde_json::from_slice(&reply.map_err(|_| PROTECTION)?).map_err(|_| PROTECTION)?;
        let receipt = &edge["receipt"];
        if receipt["request_id"] != request_id
            || receipt["decision"] != decision
            || receipt["harness"] != HARNESS
            || receipt["event_name"] != EVENT
            || receipt["payload_kind"] != "inline"
            || (decision == "allow"
                && !matches!(receipt["policy_action"].as_str(), Some("allow" | "warn")))
            || receipt["runtime_identity"] != request.expected_runtime
            || receipt["policy_generation"] != generation
            || receipt["policy_digest"] != binding["policy_digest"]
            || receipt["observe_mode"].as_bool() != Some(false)
            || !receipt["request_digest"].is_string()
        {
            return Err(PROTECTION);
        }
        Ok(receipt.clone())
    };
    // These commands are classifier inputs. Neither command is executed.
    let allow = probe("pwd", "allow")?;
    let deny = probe("rm -rf /", "deny")?;
    if allow["request_digest"] == deny["request_digest"] {
        return Err("admission_request_mismatch");
    }
    Ok(json!({
        "policy_generation": generation,
        "policy_digest": binding["policy_digest"],
        "allow_receipt": allow,
        "deny_receipt": deny,
    }))
}

fn remaining_ms(deadline: Instant) -> Result<u64, &'static str> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(DEADLINE);
    }
    Ok(remaining.as_millis().max(1) as u64)
}

fn is_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}
