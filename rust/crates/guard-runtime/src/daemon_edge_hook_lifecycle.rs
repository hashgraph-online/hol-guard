//! The lifecycle hooks the daemon answers without a policy review: Claude
//! Code's permission prompt, permission dialog and turn end, and the
//! `PermissionRequest` other harnesses ask after their own `PreToolUse`.
//!
//! Each Claude event is one hook-authority-state op on the Guard store, run
//! here in the daemon. Lifecycle events can use the active vault key locally.
//! Linux permission events can also resolve authenticated mirrored material.
//! The shared secret store handles other backends and legacy records.
//!
//! Claude approval-question writes hold the policy-integrity generation lock.
//! A local vault write finalizes under that same lock. The shared policy store
//! reacquires the lock to finalize its writes and observes the hook deadline.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use guard_contracts::{
    HookAuthorityStateRequestV1, HOOK_AUTHORITY_STATE_MAX_BYTES,
    HOOK_AUTHORITY_STATE_REQUEST_SCHEMA,
};
use serde_json::{json, Map, Value};

use super::Hook;
use crate::claude_hook_bridge_render::py_strip;
use crate::hook_direct::lifecycle::passthrough_permission_response;
use crate::policy_bundle_time::micros_to_utc_isoformat;
use crate::policy_integrity_resolver::existing_vault_material;

#[path = "daemon_edge_hook_question_vault.rs"]
mod question_vault;
use question_vault::VaultGeneration;

/// The payload fields a Claude lifecycle op records.
const LIFECYCLE_FIELDS: [&str; 5] = [
    "session_id",
    "notification_type",
    "tool_name",
    "message",
    "title",
];
/// `CLAUDE_GUARD_PERMISSION_PASSTHROUGH_KEY`: the hook bridge leaves the
/// dialog to Claude when the answer carries it.
const PERMISSION_PASSTHROUGH_KEY: &str = "guard_permission_passthrough";
/// What Claude shows when Guard could not render its notice.
const COPY_UNAVAILABLE: &str = "HOL Guard is holding this Claude request for review. The HOL Guard runtime could not render the full notice, so nothing in this prompt should be read as HOL Guard allowing the action.";

const PERMISSION_PROMPT: &str = "claude_permission_prompt";
const PERMISSION_REQUEST: &str = "claude_permission_request";
const TURN_STOP: &str = "claude_turn_stop";
const SESSION_END: &str = "SessionEnd";
const QUESTION_SETTLE: &str = "claude_question_settle";
const QUESTION_SAVE: &str = "claude_question_save";
const QUESTION_CONSUME: &str = "claude_question_consume";
/// The fields a `save` reply carries, and nothing else.
const SAVE_FIELDS: [&str; 6] = [
    "outcome",
    "artifact_id",
    "pending_artifact_hash",
    "reason",
    "source",
    "plan",
];

/// The Claude lifecycle op an event runs, if any.
fn claude_op(event: &str, payload: &Map<String, Value>) -> Option<&'static str> {
    match event {
        "Notification"
            if payload.get("notification_type").and_then(Value::as_str)
                == Some("permission_prompt") =>
        {
            Some(PERMISSION_PROMPT)
        }
        "PermissionRequest" => Some(PERMISSION_REQUEST),
        "Stop" => Some(TURN_STOP),
        _ => None,
    }
}

/// The answer when the op returned no harness response. A turn end with no
/// answer goes on to the review.
fn fallback(op: &str) -> Option<Value> {
    match op {
        TURN_STOP => None,
        // Without a pending review to present, the dialog stays Claude's own.
        PERMISSION_REQUEST => Some(json!({
            PERMISSION_PASSTHROUGH_KEY: true,
            "hookSpecificOutput": {"hookEventName": "PermissionRequest"},
        })),
        _ => Some(json!({
            "systemMessage": COPY_UNAVAILABLE,
            "hookSpecificOutput": {
                "hookEventName": "Notification",
                "additionalContext": COPY_UNAVAILABLE,
            },
        })),
    }
}

fn session_id(payload: &Map<String, Value>) -> Option<&str> {
    payload
        .get("session_id")
        .and_then(Value::as_str)
        .map(py_strip)
        .filter(|value| !value.is_empty())
}

/// The op's request, as `hook_authority_state` built it.
pub(super) fn request(
    store_path: &str,
    guard_home: &str,
    op: &str,
    now: &str,
    key: Option<&Map<String, Value>>,
    payload: &Map<String, Value>,
) -> Option<HookAuthorityStateRequestV1> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).ok()?;
    let hex: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut wire = json!({
        "schema": HOOK_AUTHORITY_STATE_REQUEST_SCHEMA,
        "request_id": format!("hook-authority-state-{hex}"),
        "store_path": store_path,
        "guard_home": guard_home,
        "op": op,
        "now": now,
    });
    let fields = wire.as_object_mut()?;
    if let Some(key) = key {
        for name in ["integrity_key_b64", "integrity_key_id"] {
            if let Some(value) = key.get(name).filter(|value| value.is_string()) {
                fields.insert(name.to_owned(), value.clone());
            }
        }
    }
    // `_optional_string(payload.get("session_id"))`.
    if let Some(session_id) = session_id(payload) {
        fields.insert("session_id".to_owned(), session_id.into());
    }
    let recorded: Map<String, Value> = LIFECYCLE_FIELDS
        .iter()
        .filter_map(|name| Some(((*name).to_owned(), payload.get(*name)?.clone())))
        .collect();
    fields.insert("payload".to_owned(), Value::Object(recorded));
    serde_json::from_value(wire).ok()
}

/// `claude_guard_question_request`: the fields the op reads, or `None` when
/// the hook cannot be the question. Claude's `answers` map becomes ordered
/// pairs. The daemon's maps do not keep the hook's order. Distinct normalized
/// keys give the same match in any order. Leave collisions to the worker.
pub(super) fn question(payload: &Map<String, Value>) -> Option<Map<String, Value>> {
    let tool_name = payload.get("tool_name")?;
    if py_strip(tool_name.as_str()?).to_lowercase() != "askuserquestion" {
        return None;
    }
    let mut response = payload.get("tool_response").cloned().unwrap_or(Value::Null);
    let mut answers = Value::Null;
    if let Value::Object(fields) = &mut response {
        if let Some(Value::Object(raw)) = fields.get("answers") {
            let mut questions = BTreeSet::new();
            if !raw
                .keys()
                .all(|key| questions.insert(crate::claude_guard_question::normalize(key)))
            {
                return None;
            }
            answers = Value::Array(
                raw.iter()
                    .map(|(question, answer)| json!([question, answer]))
                    .collect(),
            );
        }
        fields.remove("answers");
    }
    let Value::Object(question) = json!({
        "event": "PostToolUse",
        "tool_name": tool_name,
        "tool_input": payload.get("tool_input").cloned().unwrap_or(Value::Null),
        "tool_response": response,
        "response_answers": answers,
    }) else {
        return None;
    };
    Some(question)
}

/// What `settle_claude_guard_question` read from the op's reply.
#[derive(Debug, PartialEq)]
pub(super) enum Settled {
    /// The prompt was not seen or not answered: the hook answers `{}`.
    Answered,
    /// The answer to save, as the library step takes it.
    Save(Map<String, Value>),
}

/// The reply as `settle_claude_guard_question` read it; `None` when the call
/// is not the question or the reply is malformed.
pub(super) fn settled(reply: &Value) -> Option<Settled> {
    let fields = reply.as_object()?;
    let outcome = fields.get("outcome")?.as_str()?;
    if matches!(outcome, "none" | "unseen" | "unanswered") && fields.len() == 1 {
        return (outcome != "none").then_some(Settled::Answered);
    }
    let has_pending_id = fields.contains_key("pending_id");
    if outcome != "save"
        || fields.len() != SAVE_FIELDS.len() + usize::from(has_pending_id)
        || !SAVE_FIELDS.iter().all(|name| fields.contains_key(*name))
        || (has_pending_id && fields["pending_id"].as_str().is_none_or(str::is_empty))
    {
        return None;
    }
    let texts = ["artifact_id", "pending_artifact_hash", "reason", "source"];
    if !texts
        .iter()
        .all(|name| fields[*name].as_str().is_some_and(|text| !text.is_empty()))
    {
        return None;
    }
    let mut save = fields.clone();
    save.remove("outcome");
    Some(Settled::Save(save))
}

/// `os.path.expanduser("~")` in the daemon's environment.
fn tilde_home() -> Option<String> {
    let environment: std::collections::BTreeMap<String, String> = std::env::vars().collect();
    crate::hook_direct::saved_decision::review_request::expanded_home(&environment)
}

fn now_isoformat() -> Option<String> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    micros_to_utc_isoformat(i64::try_from(elapsed.as_micros()).ok()?, "+00:00")
}

impl Hook<'_> {
    /// The lifecycle answer for `event`, or `None` when the hook goes on to
    /// the policy review.
    pub(super) fn lifecycle(
        &self,
        harness: &str,
        event: &str,
        payload: &Map<String, Value>,
        expires: f64,
    ) -> Option<Value> {
        if event == SESSION_END {
            return self.session_end(harness, payload);
        }
        if harness == "claude-code" {
            if event == "PostToolUse" {
                return self.settle_question(payload, expires);
            }
            if let Some(op) = claude_op(event, payload) {
                return self
                    .authority_op(op, payload, expires, |_| {})
                    .and_then(|reply| reply.get("harness_response").cloned())
                    .filter(Value::is_object)
                    .or_else(|| fallback(op));
            }
        }
        passthrough_permission_response(harness, event)
    }

    /// A harness session ended: its browser sessions, and the debugging ports recorded on them,
    /// go with it (BP-T040). Claude Code's `SessionEnd` cannot be blocked and needs no answer, so it
    /// gets `{}`; another harness's goes on as before.
    fn session_end(&self, harness: &str, payload: &Map<String, Value>) -> Option<Value> {
        crate::browser_debug_ports::on_lifecycle_event(
            "sessionend",
            &self.config.guard_home,
            harness,
            payload,
        );
        (harness == "claude-code").then(|| json!({}))
    }

    /// `_settle_claude_guard_question`: `{}` once the question settled the
    /// session's pending review, `None` when the hook goes on to the review.
    fn settle_question(&self, payload: &Map<String, Value>, expires: f64) -> Option<Value> {
        let session_id = session_id(payload)?;
        let question = question(payload)?;
        let (reply, vault_key) =
            self.authority_op_with_vault_key(QUESTION_SETTLE, payload, expires, |request| {
                request.payload = Some(Value::Object(question));
                request.tilde_home = tilde_home();
            })?;
        match settled(&reply)? {
            Settled::Answered => Some(json!({})),
            Settled::Save(mut save) => {
                let (host_finalization, save) =
                    crate::daemon_edge::reads::writes::policy_write::locked_for(
                        self.config,
                        super::budget_left(expires),
                        || {
                            save.insert("session_id".to_owned(), session_id.into());
                            let mut vault = vault_key.as_deref().and_then(|key_id| {
                                VaultGeneration::prepare(
                                    self.config.guard_home(),
                                    self.config.store_path(),
                                    key_id,
                                )
                            });
                            if super::budget_left(expires) < Duration::from_millis(1) {
                                return None;
                            }
                            let integrity = match &mut vault {
                                Some(vault) => vault.begin()?,
                                None => self.call_by(
                                    "policy.integrity_begin",
                                    json!({"now": now_isoformat()?, "sign": true}),
                                    expires,
                                )?,
                            };
                            if let Some(generation) = integrity.get("current_generation") {
                                save.insert("current_generation".to_owned(), generation.clone());
                            }
                            let cache_marker = vault.as_ref().map(VaultGeneration::cache_marker);
                            let saved =
                                self.save_question(&save, &integrity, expires, cache_marker)?;
                            if saved.get("saved") != Some(&Value::Bool(true)) {
                                return None;
                            }
                            let next = saved
                                .get("next_control_state")
                                .cloned()
                                .unwrap_or(Value::Null);
                            if let Some(vault) = vault {
                                if super::budget_left(expires) < Duration::from_millis(1) {
                                    return None;
                                }
                                vault.finalize(&next)?;
                                return Some((None, save));
                            }
                            Some((Some(next), save))
                        },
                    )?;
                if let Some(next) = host_finalization.filter(|next| !next.is_null()) {
                    let finalized = self.call_by(
                        "policy.integrity_finalize_locked",
                        json!({"next_control_state": next}),
                        expires,
                    )?;
                    if finalized.get("ok") != Some(&Value::Bool(true)) {
                        return None;
                    }
                }
                let consumed = self.authority_op(QUESTION_CONSUME, &save, expires, |request| {
                    request.payload = Some(Value::Object(save.clone()));
                })?;
                (consumed.get("consumed") == Some(&Value::Bool(true))).then(|| json!({}))
            }
        }
    }

    fn local_authority_state(
        &self,
        request: &HookAuthorityStateRequestV1,
        expires: f64,
    ) -> Option<(Value, Option<String>)> {
        use crate::hook_authority_state_op::evaluate_local_claude_lifecycle;

        if let Some(reply) =
            evaluate_local_claude_lifecycle(request, None, Duration::ZERO, now_isoformat)
        {
            return Some((reply, None));
        }
        let home = Path::new(&self.config.guard_home);
        let material = existing_vault_material(home).map(|material| (material, true));
        #[cfg(target_os = "linux")]
        let material = material.or_else(|| {
            if !matches!(request.op.as_str(), PERMISSION_PROMPT | PERMISSION_REQUEST) {
                return None;
            }
            let started = std::time::Instant::now();
            let deadline = started.checked_add(super::budget_left(expires))?;
            crate::policy_integrity_resolver::mirrored_read::existing_material(home, deadline)
                .map(|material| (material, false))
        });
        let (material, from_vault) = material?;
        let wait = super::budget_left(expires);
        if wait < Duration::from_millis(1) {
            return None;
        }
        let key_id = from_vault.then(|| material.key_id.clone());
        evaluate_local_claude_lifecycle(request, Some(material), wait, now_isoformat)
            .map(|reply| (reply, key_id))
    }

    /// Runs `op` with the request `shape` finishes.
    fn authority_op(
        &self,
        op: &str,
        payload: &Map<String, Value>,
        expires: f64,
        shape: impl FnOnce(&mut HookAuthorityStateRequestV1),
    ) -> Option<Value> {
        self.authority_op_with_vault_key(op, payload, expires, shape)
            .map(|(reply, _)| reply)
    }

    fn authority_op_with_vault_key(
        &self,
        op: &str,
        payload: &Map<String, Value>,
        expires: f64,
        shape: impl FnOnce(&mut HookAuthorityStateRequestV1),
    ) -> Option<(Value, Option<String>)> {
        if super::budget_left(expires) < Duration::from_millis(1) {
            return None;
        }
        let mut request = request(
            &self.config.store_path,
            &self.config.guard_home,
            op,
            &now_isoformat()?,
            None,
            payload,
        )?;
        shape(&mut request);
        if serde_json::to_vec(&request).ok()?.len() > HOOK_AUTHORITY_STATE_MAX_BYTES {
            return None;
        }
        if let Some(reply) = self.local_authority_state(&request, expires) {
            return Some(reply);
        }
        let key = self.call_by("policy.integrity_material", json!({}), expires)?;
        request.now = now_isoformat()?;
        request.integrity_key_b64 = key
            .get("integrity_key_b64")
            .and_then(Value::as_str)
            .map(str::to_owned);
        request.integrity_key_id = key
            .get("integrity_key_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        Self::evaluate_authority_state(&request, expires).map(|reply| (reply, None))
    }

    fn save_question(
        &self,
        save: &Map<String, Value>,
        key: &Map<String, Value>,
        expires: f64,
        cache_marker: Option<&str>,
    ) -> Option<Value> {
        let mut request = request(
            &self.config.store_path,
            &self.config.guard_home,
            QUESTION_SAVE,
            &now_isoformat()?,
            Some(key),
            save,
        )?;
        request.payload = Some(Value::Object(save.clone()));
        if let Some(cache_marker) = cache_marker {
            let wait = Self::authority_wait(&request, expires)?;
            crate::hook_authority_state_op::save_vault_question(&request, cache_marker, wait).ok()
        } else {
            Self::evaluate_authority_state(&request, expires)
        }
    }

    fn evaluate_authority_state(
        request: &HookAuthorityStateRequestV1,
        expires: f64,
    ) -> Option<Value> {
        let wait = Self::authority_wait(request, expires)?;
        crate::hook_authority_state_op::evaluate_within(request, wait).ok()
    }

    fn authority_wait(request: &HookAuthorityStateRequestV1, expires: f64) -> Option<Duration> {
        if serde_json::to_vec(request).ok()?.len() > HOOK_AUTHORITY_STATE_MAX_BYTES {
            return None;
        }
        // The store wait shares what is left of the hook's deadline.
        let wait = super::budget_left(expires);
        if wait < Duration::from_millis(1) {
            return None;
        }
        Some(wait)
    }
}

#[cfg(test)]
#[path = "daemon_edge_hook_lifecycle_tests.rs"]
mod tests;
