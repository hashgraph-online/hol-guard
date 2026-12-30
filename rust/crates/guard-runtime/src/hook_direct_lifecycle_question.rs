//! Native settlement for Claude's HOL Guard question lifecycle.

use std::path::Path;
use std::time::{Duration, Instant};

use base64ct::{Base64UrlUnpadded, Encoding};
use guard_contracts::{HookAuthorityStateRequestV1, HOOK_AUTHORITY_STATE_REQUEST_SCHEMA};
use serde_json::{json, Map, Value};

use super::super::{workspace::python_strip, HookDirectDefer};
use super::utc_now_isoformat;
use crate::encrypted_secret_store::EncryptedFileSecretStore;
use crate::hook_authority_state_op;
use crate::policy_integrity_generation::lock as policy_generation_lock;
use crate::policy_integrity_resolver::{
    build_scoped_secret_ref, finalization_state, load_policy_integrity_control_state,
    policy_integrity_secret_material, POLICY_INTEGRITY_CONTROL_REF,
};

const QUESTION_SETTLE: &str = "claude_question_settle_hook";
const QUESTION_SAVE: &str = "claude_question_save";
const QUESTION_CONSUME: &str = "claude_question_consume";
const QUESTION_LOCK_WAIT: Duration = Duration::from_millis(250);
pub(crate) const QUESTION_TOOL: &str = "askuserquestion";

/// Answer Claude's HOL Guard `AskUserQuestion` in the direct resident lane.
///
/// The daemon used to reach this path through a Python worker bridge. The
/// resident now performs the same settle, signed policy write, integrity
/// finalization and pending-row consume sequence itself. `None` means the
/// payload is an ordinary post-tool event and should continue through the
/// normal direct edge.
pub(crate) fn claude_question_answer(
    guard_home: &str,
    home_dir: Option<&str>,
    payload: &Map<String, Value>,
    deadline: Instant,
) -> Result<Option<Value>, HookDirectDefer> {
    let Some(session_id) = payload
        .get("session_id")
        .and_then(Value::as_str)
        .and_then(|value| python_strip(value).ok())
        .flatten()
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
    else {
        return Ok(None);
    };
    let Some(question) = question_wire(payload) else {
        return Ok(None);
    };
    let resolved_home = Path::new(guard_home)
        .canonicalize()
        .map_err(|_| HookDirectDefer::PermissionNotice)?;
    let store_path = resolved_home.join("guard.db");
    let mut secrets = EncryptedFileSecretStore::new(&resolved_home);
    let Some(material) = policy_integrity_secret_material(&mut secrets, &resolved_home) else {
        return Ok(None);
    };
    let key_b64 = Base64UrlUnpadded::encode_string(&material.raw_key);
    let now = utc_now_isoformat().ok_or(HookDirectDefer::PermissionNotice)?;
    let settle = authority_request(AuthorityRequestInput {
        store_path: &store_path,
        guard_home: &resolved_home,
        op: QUESTION_SETTLE,
        now: &now,
        session_id: Some(&session_id),
        key: Some((&key_b64, &material.key_id)),
        payload: Some(Value::String(question)),
        tilde_home: home_dir,
    })?;
    let reply = hook_authority_state_op::evaluate_within(&settle, remaining(deadline))
        .map_err(|_| HookDirectDefer::PermissionNotice)?;
    match settled_reply(&reply)? {
        QuestionSettlement::Answered => Ok(Some(json!({}))),
        QuestionSettlement::None => Ok(None),
        QuestionSettlement::Save(mut save) => {
            let control_ref = build_scoped_secret_ref(POLICY_INTEGRITY_CONTROL_REF, &resolved_home);
            let lock_wait = remaining(deadline).min(QUESTION_LOCK_WAIT);
            let lock = policy_generation_lock::acquire(&resolved_home, lock_wait)
                .ok_or(HookDirectDefer::PermissionNotice)?;
            let current = match load_policy_integrity_control_state(&mut secrets, &resolved_home) {
                Some(current) => current,
                None => {
                    let initial = json!({
                        "cutover_complete": true,
                        "generation": 0,
                        "pending_generation": null,
                        "version": 1,
                    });
                    secrets
                        .set_secret(
                            &control_ref,
                            &serde_json::to_string(&initial)
                                .map_err(|_| HookDirectDefer::PermissionNotice)?,
                        )
                        .map_err(|_| HookDirectDefer::PermissionNotice)?;
                    initial
                }
            };
            let generation = current
                .get("generation")
                .and_then(Value::as_i64)
                .filter(|value| *value >= 0)
                .ok_or(HookDirectDefer::PermissionNotice)?;
            if !current.get("pending_generation").is_none_or(Value::is_null) {
                return Err(HookDirectDefer::PermissionNotice);
            }
            let next_generation = generation
                .checked_add(1)
                .ok_or(HookDirectDefer::PermissionNotice)?;
            let pending = json!({
                "cutover_complete": current["cutover_complete"].as_bool().unwrap_or(true),
                "generation": generation,
                "pending_generation": next_generation,
                "version": 1,
            });
            if secrets
                .set_secret(
                    &control_ref,
                    &serde_json::to_string(&pending)
                        .map_err(|_| HookDirectDefer::PermissionNotice)?,
                )
                .is_err()
            {
                drop(lock);
                return Err(HookDirectDefer::PermissionNotice);
            }
            save.insert("session_id".to_owned(), session_id.clone().into());
            save.insert("current_generation".to_owned(), generation.into());
            let save_request = match authority_request(AuthorityRequestInput {
                store_path: &store_path,
                guard_home: &resolved_home,
                op: QUESTION_SAVE,
                now: &now,
                session_id: Some(&session_id),
                key: Some((&key_b64, &material.key_id)),
                payload: Some(Value::Object(save.clone())),
                tilde_home: home_dir,
            }) {
                Ok(request) => request,
                Err(error) => {
                    restore_control_state(&mut secrets, &control_ref, &current);
                    drop(lock);
                    return Err(error);
                }
            };
            let saved = match hook_authority_state_op::evaluate_within(
                &save_request,
                remaining(deadline),
            ) {
                Ok(saved) => saved,
                Err(_) => {
                    restore_control_state(&mut secrets, &control_ref, &current);
                    drop(lock);
                    return Err(HookDirectDefer::PermissionNotice);
                }
            };
            if saved.get("saved") != Some(&Value::Bool(true)) {
                restore_control_state(&mut secrets, &control_ref, &current);
                drop(lock);
                return Err(HookDirectDefer::PermissionNotice);
            }
            let proposed = match saved.get("next_control_state") {
                Some(proposed) => proposed,
                None => {
                    restore_control_state(&mut secrets, &control_ref, &current);
                    drop(lock);
                    return Err(HookDirectDefer::PermissionNotice);
                }
            };
            let finalized = match finalization_state(Some(&pending), proposed) {
                Some(finalized) => finalized,
                None => {
                    restore_control_state(&mut secrets, &control_ref, &current);
                    drop(lock);
                    return Err(HookDirectDefer::PermissionNotice);
                }
            };
            let finalized_json = match serde_json::to_string(&finalized) {
                Ok(finalized_json) => finalized_json,
                Err(_) => {
                    restore_control_state(&mut secrets, &control_ref, &current);
                    drop(lock);
                    return Err(HookDirectDefer::PermissionNotice);
                }
            };
            if secrets.set_secret(&control_ref, &finalized_json).is_err() {
                restore_control_state(&mut secrets, &control_ref, &current);
                drop(lock);
                return Err(HookDirectDefer::PermissionNotice);
            }
            drop(lock);
            let consume_request = authority_request(AuthorityRequestInput {
                store_path: &store_path,
                guard_home: &resolved_home,
                op: QUESTION_CONSUME,
                now: &now,
                session_id: Some(&session_id),
                key: Some((&key_b64, &material.key_id)),
                payload: Some(Value::Object(save)),
                tilde_home: home_dir,
            })?;
            let consumed =
                hook_authority_state_op::evaluate_within(&consume_request, remaining(deadline))
                    .map_err(|_| HookDirectDefer::PermissionNotice)?;
            if consumed.get("consumed") == Some(&Value::Bool(true)) {
                Ok(Some(json!({})))
            } else {
                Err(HookDirectDefer::PermissionNotice)
            }
        }
    }
}

fn restore_control_state(secrets: &mut EncryptedFileSecretStore, control_ref: &str, state: &Value) {
    if let Ok(serialized) = serde_json::to_string(state) {
        let _ = secrets.set_secret(control_ref, &serialized);
    }
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

fn question_wire(payload: &Map<String, Value>) -> Option<String> {
    let tool_name = payload.get("tool_name")?.as_str()?;
    if !python_strip(tool_name)
        .ok()??
        .eq_ignore_ascii_case(QUESTION_TOOL)
    {
        return None;
    }
    serde_json::to_string(&json!({
        "event": "PostToolUse",
        "tool_name": tool_name,
        "tool_input": payload.get("tool_input").cloned().unwrap_or(Value::Null),
        "tool_response": payload.get("tool_response").cloned().unwrap_or(Value::Null),
    }))
    .ok()
}

#[derive(Debug, PartialEq)]
enum QuestionSettlement {
    None,
    Answered,
    Save(Map<String, Value>),
}

fn settled_reply(reply: &Value) -> Result<QuestionSettlement, HookDirectDefer> {
    let fields = reply.as_object().ok_or(HookDirectDefer::PermissionNotice)?;
    let outcome = fields
        .get("outcome")
        .and_then(Value::as_str)
        .ok_or(HookDirectDefer::PermissionNotice)?;
    if matches!(outcome, "none" | "unseen" | "unanswered") && fields.len() == 1 {
        return Ok(if outcome == "none" {
            QuestionSettlement::None
        } else {
            QuestionSettlement::Answered
        });
    }
    let has_pending_id = fields.contains_key("pending_id");
    if outcome != "save"
        || fields.len() != 6 + usize::from(has_pending_id)
        || ![
            "artifact_id",
            "pending_artifact_hash",
            "reason",
            "source",
            "plan",
        ]
        .iter()
        .all(|name| fields.contains_key(*name))
        || (has_pending_id && fields["pending_id"].as_str().is_none_or(str::is_empty))
    {
        return Err(HookDirectDefer::PermissionNotice);
    }
    for name in ["artifact_id", "pending_artifact_hash", "reason", "source"] {
        if fields[name].as_str().is_none_or(str::is_empty) {
            return Err(HookDirectDefer::PermissionNotice);
        }
    }
    let mut save = fields.clone();
    save.remove("outcome");
    Ok(QuestionSettlement::Save(save))
}

struct AuthorityRequestInput<'a> {
    store_path: &'a Path,
    guard_home: &'a Path,
    op: &'a str,
    now: &'a str,
    session_id: Option<&'a str>,
    key: Option<(&'a str, &'a str)>,
    payload: Option<Value>,
    tilde_home: Option<&'a str>,
}

fn authority_request(
    input: AuthorityRequestInput<'_>,
) -> Result<HookAuthorityStateRequestV1, HookDirectDefer> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| HookDirectDefer::PermissionNotice)?;
    let request_id = nonce
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let mut request = HookAuthorityStateRequestV1 {
        schema: HOOK_AUTHORITY_STATE_REQUEST_SCHEMA.to_owned(),
        request_id: format!("hook-authority-state-{request_id}"),
        store_path: input.store_path.to_string_lossy().into_owned(),
        guard_home: input.guard_home.to_string_lossy().into_owned(),
        op: input.op.to_owned(),
        now: input.now.to_owned(),
        session_id: input.session_id.map(str::to_owned),
        payload: input.payload,
        tilde_home: input.tilde_home.map(str::to_owned),
        ..HookAuthorityStateRequestV1::default()
    };
    if let Some((encoded, key_id)) = input.key {
        request.integrity_key_b64 = Some(encoded.to_owned());
        request.integrity_key_id = Some(key_id.to_owned());
    }
    if serde_json::to_vec(&request)
        .ok()
        .is_none_or(|bytes| bytes.len() > guard_contracts::HOOK_AUTHORITY_STATE_MAX_BYTES * 2)
    {
        return Err(HookDirectDefer::PermissionNotice);
    }
    Ok(request)
}
