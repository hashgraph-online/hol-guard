//! Bind a single observation to its result across resident generations.
//! The host owns the storage gate and forwards the request to the selected
//! resident. It cannot retry a lost observation or supply a grant verdict.

use crate::resident_query_driver::{emit, identifier, receive};
use guard_contracts::{
    LocalCliHookRequestV1, LOCAL_CLI_HOOK_FEATURE, LOCAL_CLI_HOOK_REQUEST_SCHEMA,
    LOCAL_CLI_HOOK_RESULT_SCHEMA,
};
use serde_json::json;
use std::io::{BufRead, Write};

pub(crate) const FEATURE: &str = "workspace-grant-observation-v1";
pub(crate) const COMMAND: &str = "workspace-grant-observation";
const INVALID: &str = "workspace_grant_observation_invalid";
const LIMIT: usize = 2 * 1024 * 1024;

pub(crate) fn run(mut input: impl BufRead, mut output: impl Write) -> Result<(), String> {
    let mut facts = receive(&mut input, LIMIT)?;
    let fields = facts.as_object_mut().ok_or(INVALID)?;
    fields.insert("request_id".into(), json!(identifier("local-cli-hook")?));
    fields.insert("schema".into(), json!(LOCAL_CLI_HOOK_REQUEST_SCHEMA));
    let request: LocalCliHookRequestV1 = serde_json::from_value(facts).map_err(|_| INVALID)?;
    let digest = crate::local_cli_hook_op::request_digest(&request)?;
    emit(
        &mut output,
        json!({"send": {
            "operation": "local_cli_hook",
            "required_feature": LOCAL_CLI_HOOK_FEATURE,
            "response_schema": LOCAL_CLI_HOOK_RESULT_SCHEMA,
            "max_request_bytes": LIMIT,
            "request": request
        }}),
        LIMIT,
    )?;
    let response = receive(&mut input, LIMIT)?;
    let reply = response.get("response").ok_or(INVALID)?;
    let verdict = super::local_cli_hook_grant_plan::settle(&json!({
        "request_id": request.request_id,
        "request_sha256": digest,
        "current_action": request.current_action,
        "current_reason_code": request.current_reason_code,
        "grant_allowed": request.grant_allowed,
        "reply": reply
    }))
    .unwrap_or_else(|| json!({"unbound": true}));
    // Older transports can include their own projection. Never accept a
    // disagreement even when the raw action would allow the base sandbox.
    if reply
        .get("client_settlement")
        .is_some_and(|value| value != &verdict)
        || serde_json::to_vec(&verdict).map_err(|_| INVALID)?.len() > 64 * 1024
    {
        return Err(INVALID.into());
    }
    if !reply["payload"]["connector"].is_null() && !reply["payload"]["connector"].is_object() {
        return Err(INVALID.into());
    }
    emit(&mut output, json!({"result": verdict}), LIMIT)
}
