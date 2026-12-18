//! Submit settled daemon evidence to the native resident.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, LazyLock, Mutex};
#[cfg(test)]
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};

use crate::hook_evidence_writer_op::{
    HookEvidenceWriterActionV1, HookEvidenceWriterRequestV1, HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA,
    HOOK_EVIDENCE_WRITER_RESULT_SCHEMA, MAX_REQUEST_BYTES,
};
use crate::managed_resident::{request_evidence_owner, EVIDENCE_SUBMISSION_UNCERTAIN};
use crate::package_authority_op::request_digest_with_limit;
use crate::sqlite_store_probe::start_evidence_store_recovery;

const WRITER_TIMEOUT: Duration = Duration::from_secs(5);
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);
static RECOVERIES: LazyLock<Mutex<HashMap<String, Recovery>>> = LazyLock::new(Mutex::default);

#[derive(Clone, PartialEq, Eq)]
struct RecoveryScope {
    fatal_id: String,
    store_key: String,
}

struct Recovery {
    scope: RecoveryScope,
    result: Option<mpsc::Receiver<bool>>,
}

fn poll_recovery(recoveries: &mut HashMap<String, Recovery>, home: &str) {
    let Some(recovery) = recoveries.get_mut(home) else {
        return;
    };
    let Some(result) = &recovery.result else {
        return;
    };
    match result.try_recv() {
        Ok(true) => recovery.result = None,
        Ok(false) | Err(mpsc::TryRecvError::Disconnected) => {
            recoveries.remove(home);
        }
        Err(mpsc::TryRecvError::Empty) => {}
    }
}

#[derive(Deserialize)]
pub(super) struct Fatal {
    pub(super) id: String,
    pub(super) code: String,
    store_key: Option<String>,
}

pub(super) enum Outcome {
    /// The complete post-tool envelope was too large. Neither part has been sent.
    Split([Vec<u8>; 2]),
    /// No request was delivered. The compatibility path may submit it.
    Forward,
    /// The native writer handled it, or may have handled it before losing its reply.
    Complete,
    Recover(Fatal),
}

pub(super) struct Writer {
    guard_home: String,
    source: String,
    observed_fatal: Option<RecoveryScope>,
}

impl Writer {
    pub(super) fn new(guard_home: &str, source: &str) -> Self {
        Self {
            guard_home: guard_home.to_owned(),
            source: source.to_owned(),
            observed_fatal: None,
        }
    }

    pub(super) fn recover(&mut self, fatal: Fatal, timeout: Duration) {
        self.recover_with(
            fatal,
            timeout,
            crate::sqlite_store_probe::recover_evidence_store,
        );
    }

    fn recover_with(
        &mut self,
        fatal: Fatal,
        timeout: Duration,
        recover: impl FnOnce(&Path, &str, &str, Duration) -> bool + Send + 'static,
    ) {
        let Some(store_key) = fatal.store_key else {
            // Leave the notice pending in the resident. A prior observation
            // cannot authorize this unidentified store's repair or ACK.
            self.observed_fatal = None;
            return;
        };
        let scope = RecoveryScope {
            fatal_id: fatal.id,
            store_key,
        };
        let mut recoveries = RECOVERIES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        poll_recovery(&mut recoveries, &self.guard_home);
        let keep = recoveries
            .get(&self.guard_home)
            .is_some_and(|recovery| recovery.result.is_some() || recovery.scope == scope);
        if keep {
            self.observed_fatal = Some(scope);
            return;
        }
        let key = scope.store_key.clone();
        // Storage can stall inside an OS call. Never wait for it in the
        // evidence drain. Keep the result until the resident confirms the ack.
        if let Some(receiver) =
            start_evidence_store_recovery(Path::new(&self.guard_home), move |home| {
                recover(home, &fatal.code, &key, timeout)
            })
        {
            recoveries.insert(
                self.guard_home.clone(),
                Recovery {
                    scope: scope.clone(),
                    result: Some(receiver),
                },
            );
        }
        self.observed_fatal = Some(scope);
    }

    fn fatal_ack(&self) -> Option<String> {
        let scope = self.observed_fatal.as_ref()?;
        let mut recoveries = RECOVERIES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        poll_recovery(&mut recoveries, &self.guard_home);
        let recovery = recoveries.get(&self.guard_home)?;
        (recovery.result.is_none() && &recovery.scope == scope).then(|| scope.fatal_id.clone())
    }

    fn acknowledge_recovery(&mut self) {
        let Some(scope) = self.observed_fatal.take() else {
            return;
        };
        let mut recoveries = RECOVERIES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if recoveries
            .get(&self.guard_home)
            .is_some_and(|recovery| recovery.result.is_none() && recovery.scope == scope)
        {
            recoveries.remove(&self.guard_home);
        }
    }

    pub(super) fn submit(&mut self, call: &[u8]) -> Outcome {
        let Some(action) = action(call) else {
            return Outcome::Forward;
        };
        let request = HookEvidenceWriterRequestV1 {
            schema: HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA.to_owned(),
            request_id: format!(
                "daemon-evidence-{}-{}",
                std::process::id(),
                NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed),
            ),
            guard_home: self.guard_home.clone(),
            source: self.source.clone(),
            store_fatal_ack: self.fatal_ack(),
            action,
        };
        let Ok(payload) = serde_json::to_vec(&json!({
            "operation": "hook_evidence_writer",
            "request": request,
            "deadline_budget_ms": WRITER_TIMEOUT.as_millis(),
        })) else {
            return Outcome::Forward;
        };
        if payload.len() > MAX_REQUEST_BYTES {
            return split_post_tool(call).map_or(Outcome::Forward, Outcome::Split);
        }
        let Some(state) = state_directory(Path::new(&self.guard_home)) else {
            return Outcome::Forward;
        };
        let Ok(digest) = request_digest_with_limit(&request, MAX_REQUEST_BYTES) else {
            return Outcome::Forward;
        };
        match request_evidence_owner(&state, &payload, Instant::now() + WRITER_TIMEOUT) {
            Ok(reply) => match reply_outcome(&reply, &request.request_id, &digest) {
                Ok(outcome) => {
                    if request.store_fatal_ack.is_some() {
                        self.acknowledge_recovery();
                    }
                    outcome
                }
                Err(code) => self.record_failure(code),
            },
            Err(error) if error == EVIDENCE_SUBMISSION_UNCERTAIN => {
                self.record_failure(EVIDENCE_SUBMISSION_UNCERTAIN)
            }
            Err(_) => Outcome::Forward,
        }
    }

    fn record_failure(&self, code: &str) -> Outcome {
        let _ = super::super::super::reads::record_diagnostic(
            Path::new(&self.guard_home),
            "daemon_evidence_submission_failed",
            Some(code),
        );
        Outcome::Complete
    }
}

fn state_directory(home: &Path) -> Option<PathBuf> {
    let state = home.canonicalize().ok()?.join("native-runtime");
    let metadata = state.symlink_metadata().ok()?;
    metadata.is_dir().then_some(state)
}

fn effect(call: &[u8]) -> Option<Value> {
    let body = call
        .strip_prefix(super::CALL_PREFIX)?
        .strip_suffix(b"}\n")?;
    crate::strict_json_value(body).ok()
}

// Keep the original effect format for each part. If no owner is reachable,
// the library can take that part alone without resending the other one.
fn split_post_tool(call: &[u8]) -> Option<[Vec<u8>; 2]> {
    let mut effect = effect(call)?;
    if effect["method"] != "submit_post_tool_edge_evidence" {
        return None;
    }
    let fields = effect.get_mut("fields")?.as_object_mut()?;
    if !fields.get("payload")?.is_object() || !fields.get("receipt")?.is_object() {
        return None;
    }
    let harness = fields.get("harness")?.as_str()?;
    let receipt = super::super::call_body(
        "hook.dispatch_evidence",
        &json!({
            "method": "submit_post_tool_edge_evidence",
            "fields": {"harness": harness, "receipt": fields.get("receipt")?, "payload": null},
        }),
    )?;
    fields.insert("receipt".to_owned(), Value::Null);
    let activity = super::super::call_body("hook.dispatch_evidence", &effect)?;
    Some([receipt, activity])
}

fn action(call: &[u8]) -> Option<HookEvidenceWriterActionV1> {
    let mut effect = effect(call)?;
    let method = effect.get_mut("method")?.take();
    let fields = effect.get_mut("fields")?.as_object_mut()?;
    let mut discovery_recorded = None;
    let name = match method.as_str()? {
        "submit_hook_edge_evidence" => {
            if let Some(response) = fields
                .get_mut("activity")
                .and_then(|activity| activity.get_mut("response"))
                .and_then(Value::as_object_mut)
            {
                response.retain(|key, _| {
                    matches!(
                        key.as_str(),
                        "policy_action" | "prompted" | "approval_reuse_status"
                    )
                });
            }
            "submit_hook_edge_evidence"
        }
        "submit_post_tool_edge_evidence" => {
            discovery_recorded = Some(
                fields
                    .remove("discovery_recorded")
                    .unwrap_or(Value::Bool(false))
                    .as_bool()?,
            );
            if fields.get("payload").is_none_or(Value::is_null) {
                fields.remove("harness");
            } else {
                fields.insert("event".to_owned(), json!("PostToolUse"));
            }
            "submit_post_tool_activity"
        }
        "submit_post_tool_activity" => "submit_post_tool_activity",
        _ => return None,
    };
    fields.insert("action".to_owned(), json!(name));
    let action = serde_json::from_value(effect.get_mut("fields")?.take()).ok()?;
    match (action, discovery_recorded) {
        (HookEvidenceWriterActionV1::SubmitPostToolActivity(activity), Some(recorded)) => {
            activity.into_submission(true, recorded)
        }
        (action, _) => Some(action),
    }
}

fn reply_outcome(reply: &[u8], request_id: &str, digest: &str) -> Result<Outcome, &'static str> {
    let reply = crate::strict_json_value(reply).map_err(|_| "invalid_writer_reply")?;
    if reply["schema"] != HOOK_EVIDENCE_WRITER_RESULT_SCHEMA
        || reply["request_id"] != request_id
        || reply["request_sha256"] != digest
    {
        return Err("invalid_writer_reply");
    }
    if reply["status"] == "error" {
        // Keep messages and arbitrary reply strings out of the daemon log.
        return Err(match reply["code"].as_str() {
            Some("invalid_schema") => "invalid_schema",
            Some("invalid_guard_home") => "invalid_guard_home",
            Some("writer_unavailable") => "writer_unavailable",
            _ => "writer_refused",
        });
    }
    if reply["status"] != "ok" || reply["code"] != "ok" || !reply["payload"]["queued"].is_boolean()
    {
        return Err("invalid_writer_reply");
    }
    let fatal = &reply["payload"]["store_fatal"];
    if fatal["recovery_owner"] == "resident" && fatal["store_key"].is_string() {
        return Ok(Outcome::Complete);
    }
    Ok(serde_json::from_value(fatal.clone())
        .map(Outcome::Recover)
        .unwrap_or(Outcome::Complete))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_daemon_acknowledges_a_fatal_notice_only_after_native_recovery() {
        let temporary = tempfile::tempdir().unwrap();
        let home = temporary.path().canonicalize().unwrap();
        let home_text = home.to_str().unwrap();
        std::fs::write(home.join("guard.db"), b"not a SQLite database").unwrap();
        let mut writer = Writer::new(home_text, "guard");
        let fatal = || Fatal {
            id: "fatal-fixture".to_owned(),
            code: "native_guard_store_sqlite_corrupt".to_owned(),
            store_key: crate::sqlite_store_probe::evidence_store_key(&home.join("guard.db"))
                .unwrap(),
        };
        writer.recover(fatal(), WRITER_TIMEOUT);
        assert_eq!(finish_recovery(&mut writer), None);

        drop(crate::hook_evidence_store_gate::hold_storage_gate(&home, WRITER_TIMEOUT).unwrap());
        writer.recover(fatal(), WRITER_TIMEOUT);
        assert_eq!(
            finish_recovery(&mut writer).as_deref(),
            Some("fatal-fixture")
        );
    }

    fn finish_recovery(writer: &mut Writer) -> Option<String> {
        let deadline = Instant::now() + super::super::DISPATCH_TIMEOUT;
        loop {
            let ack = writer.fatal_ack();
            let running = RECOVERIES
                .lock()
                .unwrap()
                .get(&writer.guard_home)
                .is_some_and(|recovery| recovery.result.is_some());
            if !running {
                return ack;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn a_stalled_recovery_leaves_submissions_free_and_survives_dispatcher_replacement() {
        let temporary = tempfile::tempdir().unwrap();
        let home = temporary.path().to_str().unwrap();
        let mut writer = Writer::new(home, "guard");
        let fatal = || Fatal {
            id: "fatal-fixture".to_owned(),
            code: "native_guard_store_sqlite_corrupt".to_owned(),
            store_key: Some("fixture-store".to_owned()),
        };
        let (release, blocked) = mpsc::channel();
        writer.recover_with(fatal(), WRITER_TIMEOUT, move |_, _, _, _| {
            blocked.recv_timeout(WRITER_TIMEOUT).is_ok()
        });
        let call = crate::daemon_edge::library::call_body(
            "hook.dispatch_evidence",
            &json!({"method": "submit_post_tool_activity", "fields": {
                "harness": "codex", "event": "PostToolUse", "payload": {},
            }}),
        )
        .unwrap();
        assert!(matches!(writer.submit(&call), Outcome::Forward));
        assert!(writer.fatal_ack().is_none());

        drop(writer);
        let mut replacement = Writer::new(home, "guard");
        let mut other_store = fatal();
        other_store.store_key = Some("other-store".to_owned());
        replacement.recover_with(other_store, WRITER_TIMEOUT, |_, _, _, _| {
            panic!("the original recovery is still running")
        });
        release.send(()).unwrap();
        assert_eq!(finish_recovery(&mut replacement), None);
        drop(replacement);

        let mut replacement = Writer::new(home, "guard");
        replacement.recover_with(fatal(), WRITER_TIMEOUT, |_, _, _, _| {
            panic!("the original recovery already completed")
        });
        assert_eq!(replacement.fatal_ack().as_deref(), Some("fatal-fixture"));
        let mut keyless = fatal();
        keyless.store_key = None;
        replacement.recover_with(keyless, WRITER_TIMEOUT, |_, _, _, _| {
            panic!("an unidentified store must not be repaired")
        });
        assert_eq!(replacement.fatal_ack(), None);
        replacement.recover_with(fatal(), WRITER_TIMEOUT, |_, _, _, _| {
            panic!("the scoped recovery remains available")
        });
        assert_eq!(replacement.fatal_ack().as_deref(), Some("fatal-fixture"));
        replacement.acknowledge_recovery();
        assert!(!RECOVERIES.lock().unwrap().contains_key(home));
    }

    fn writer_action(method: &str, fields: Value) -> Value {
        let request = json!({"method": method, "fields": fields});
        let call =
            crate::daemon_edge::library::call_body("hook.dispatch_evidence", &request).unwrap();
        serde_json::to_value(action(&call).unwrap()).unwrap()
    }

    #[test]
    fn a_pre_tool_effect_keeps_its_receipt_link_and_projects_activity_fields() {
        let request = writer_action(
            "submit_hook_edge_evidence",
            json!({
                "receipt": {"decision_id": "decision"}, "receipt_recorded": true,
                "activity": {"harness": "codex", "payload": {}, "settled": true,
                    "response": {"policy_action": "allow", "unrelated": true}},
                "activity_recorded": false,
            }),
        );
        assert_eq!(request["action"], "submit_hook_edge_evidence");
        assert_eq!(request["receipt"]["decision_id"], "decision");
        assert_eq!(request["receipt_recorded"], true);
        assert_eq!(
            request["activity"]["response"],
            json!({"policy_action": "allow"})
        );
    }

    #[test]
    fn post_tool_evidence_preserves_discovery_ownership() {
        let mut fields = json!({"harness": "codex", "receipt": {}, "payload": {}});
        for (recorded, expected) in [
            (false, "submit_post_tool_activity"),
            (true, "submit_remaining_post_tool_activity"),
        ] {
            fields["discovery_recorded"] = json!(recorded);
            let request = writer_action("submit_post_tool_edge_evidence", fields.clone());
            assert_eq!(request["action"], expected);
            assert_eq!(request["event"], "PostToolUse");
            assert_eq!(request["receipt"], json!({}));
        }
        fields["payload"] = Value::Null;
        assert_eq!(
            writer_action("submit_post_tool_edge_evidence", fields),
            json!({"action": "submit_native_decision_receipt", "receipt": {}})
        );
    }

    #[test]
    fn oversized_post_tool_pairs_split_before_transport_without_repeating_discovery() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir(home.path().join("native-runtime")).unwrap();
        let mut writer = Writer::new(home.path().to_str().unwrap(), "guard");
        let part = "x".repeat(MAX_REQUEST_BYTES / 2);
        let frame = json!({"method":"submit_post_tool_edge_evidence", "fields": {
            "harness":"codex", "payload":{"data":part}, "receipt":{"data":part},
            "discovery_recorded":true,
        }});
        let call =
            crate::daemon_edge::library::call_body("hook.dispatch_evidence", &frame).unwrap();
        let Outcome::Split([receipt, activity]) = writer.submit(&call) else {
            panic!("expected two unsent submissions");
        };
        for single in [&receipt, &activity] {
            assert!(single.len() < MAX_REQUEST_BYTES);
            assert!(split_post_tool(single).is_none());
        }
        let first = serde_json::to_value(action(&receipt).unwrap()).unwrap();
        assert_eq!(first["action"], "submit_native_decision_receipt");
        assert_eq!(first["receipt"], frame["fields"]["receipt"]);
        assert!(first.get("payload").is_none());
        let second = serde_json::to_value(action(&activity).unwrap()).unwrap();
        assert_eq!(second["action"], "submit_remaining_post_tool_activity");
        assert_eq!(second["payload"], frame["fields"]["payload"]);
        assert!(second.get("receipt").is_none());
    }

    #[test]
    fn only_post_tool_pairs_can_split() {
        let mut frame = json!({"method":"submit_post_tool_edge_evidence", "fields": {
            "harness":"codex", "payload":{}, "receipt":{},
        }});
        let call = |frame: &Value| {
            crate::daemon_edge::library::call_body("hook.dispatch_evidence", frame).unwrap()
        };
        let [_, activity] = split_post_tool(&call(&frame)).unwrap();
        let second = serde_json::to_value(action(&activity).unwrap()).unwrap();
        assert_eq!(second["action"], "submit_post_tool_activity");
        frame["method"] = json!("submit_hook_edge_evidence");
        assert!(split_post_tool(&call(&frame)).is_none());
        frame["method"] = json!("submit_post_tool_edge_evidence");
        frame["fields"]["receipt"] = Value::Null;
        assert!(split_post_tool(&call(&frame)).is_none());
    }

    #[test]
    fn only_a_bound_writer_reply_can_request_store_recovery() {
        let mut result = json!({
            "schema": HOOK_EVIDENCE_WRITER_RESULT_SCHEMA,
            "request_id": "sent", "request_sha256": "digest", "status": "ok", "code": "ok",
            "payload": {"queued": true, "store_fatal": {"id": "fatal", "code": "error"}},
        });
        let reply = serde_json::to_vec(&result).unwrap();
        assert!(matches!(
            reply_outcome(&reply, "sent", "other"),
            Err("invalid_writer_reply")
        ));
        assert!(matches!(
            reply_outcome(&reply, "other", "digest"),
            Err("invalid_writer_reply")
        ));
        assert!(
            matches!(reply_outcome(&reply, "sent", "digest"), Ok(Outcome::Recover(fatal)) if fatal.id == "fatal")
        );
        result["payload"]["store_fatal"]["store_key"] = json!("store");
        result["payload"]["store_fatal"]["recovery_owner"] = json!("resident");
        let reply = serde_json::to_vec(&result).unwrap();
        assert!(matches!(
            reply_outcome(&reply, "sent", "digest"),
            Ok(Outcome::Complete)
        ));
    }

    #[test]
    fn a_bound_writer_refusal_logs_only_its_known_code_without_retry() {
        let home = tempfile::tempdir().unwrap();
        let writer = Writer::new(home.path().to_str().unwrap(), "daemon");
        let mut response = json!({
            "schema": HOOK_EVIDENCE_WRITER_RESULT_SCHEMA,
            "request_id": "sent", "request_sha256": "digest", "status": "error",
            "code": "writer_unavailable", "payload": {"message": "sensitive evidence"},
        });
        let reply = serde_json::to_vec(&response).unwrap();
        let code = reply_outcome(&reply, "sent", "digest").err().unwrap();
        assert!(matches!(writer.record_failure(code), Outcome::Complete));
        let line = std::fs::read_to_string(home.path().join("logs/daemon.log")).unwrap();
        let entry = crate::strict_json_value(line.as_bytes()).unwrap();
        assert_eq!(entry["event"], "daemon_evidence_submission_failed");
        assert_eq!(entry["detail"], "writer_unavailable");
        assert!(!line.contains("sensitive evidence"));

        response["code"] = json!("sensitive evidence");
        let reply = serde_json::to_vec(&response).unwrap();
        assert!(matches!(
            reply_outcome(&reply, "sent", "digest"),
            Err("writer_refused")
        ));
    }

    #[test]
    fn a_state_error_before_delivery_leaves_the_compatibility_path_available() {
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join("native-runtime"), b"not a directory").unwrap();
        let effect = json!({"method": "submit_post_tool_activity", "fields": {
            "harness": "claude-code",
            "event": "PostToolUse",
            "payload": {},
        }});
        let call =
            crate::daemon_edge::library::call_body("hook.dispatch_evidence", &effect).unwrap();
        let mut writer = Writer::new(home.path().to_str().unwrap(), "guard");
        assert!(matches!(writer.submit(&call), Outcome::Forward));
    }

    #[test]
    fn an_unprovisioned_owner_falls_back_before_startup() {
        let home = tempfile::tempdir().unwrap();
        let state = crate::resident_state::ensure_private_directory(
            &home.path().join("native-runtime"),
            true,
        )
        .unwrap();
        let effect = json!({"method": "submit_post_tool_activity", "fields": {
            "harness": "claude-code",
            "event": "PostToolUse",
            "payload": {},
        }});
        let call =
            crate::daemon_edge::library::call_body("hook.dispatch_evidence", &effect).unwrap();
        let mut writer = Writer::new(home.path().to_str().unwrap(), "guard");
        assert!(matches!(writer.submit(&call), Outcome::Forward));
        assert!(
            crate::resident_state::discover_home_states_prefer(&state, None)
                .unwrap()
                .is_empty()
        );
    }

    #[cfg(unix)]
    #[test]
    fn state_cannot_redirect_startup_to_another_home() {
        let home = tempfile::tempdir().unwrap();
        let other_home = tempfile::tempdir().unwrap();
        let other_state = other_home.path().join("native-runtime");
        std::fs::create_dir(&other_state).unwrap();
        std::os::unix::fs::symlink(&other_state, home.path().join("native-runtime")).unwrap();
        assert!(state_directory(home.path()).is_none());
    }
}

#[cfg(test)]
#[path = "daemon_edge_library_evidence_owner_tests.rs"]
mod owner_tests;
