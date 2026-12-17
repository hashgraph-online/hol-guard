//! Submit settled daemon evidence to the existing native resident.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::hook_evidence_writer_op::{
    HookEvidenceWriterActionV1, HookEvidenceWriterRequestV1, HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA,
    HOOK_EVIDENCE_WRITER_RESULT_SCHEMA, MAX_REQUEST_BYTES,
};
use crate::managed_resident::{request_existing_owner, EVIDENCE_SUBMISSION_UNCERTAIN};
use crate::package_authority_op::request_digest_with_limit;

const WRITER_TIMEOUT: Duration = Duration::from_secs(5);
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Deserialize, Serialize)]
pub(super) struct Fatal {
    pub(super) id: String,
    code: String,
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
    state_dir: PathBuf,
    fatal_ack: Option<String>,
}

impl Writer {
    pub(super) fn new(guard_home: &str, source: &str) -> Self {
        Self {
            guard_home: guard_home.to_owned(),
            source: source.to_owned(),
            state_dir: Path::new(guard_home).join("native-runtime"),
            fatal_ack: None,
        }
    }

    pub(super) fn acknowledge(&mut self, id: String) {
        self.fatal_ack = Some(id);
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
            store_fatal_ack: self.fatal_ack.clone(),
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
        let Ok(state) = std::fs::canonicalize(&self.state_dir) else {
            return Outcome::Forward;
        };
        let Ok(digest) = request_digest_with_limit(&request, MAX_REQUEST_BYTES) else {
            return Outcome::Forward;
        };
        match request_existing_owner(&state, &payload, Instant::now() + WRITER_TIMEOUT) {
            Ok(None) => Outcome::Forward,
            Ok(Some(reply)) => match reply_outcome(&reply, &request.request_id, &digest) {
                Ok(outcome) => {
                    self.fatal_ack = None;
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
    Ok(
        serde_json::from_value(reply["payload"]["store_fatal"].clone())
            .map(Outcome::Recover)
            .unwrap_or(Outcome::Complete),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let reply = serde_json::to_vec(&json!({
            "schema": HOOK_EVIDENCE_WRITER_RESULT_SCHEMA,
            "request_id": "sent", "request_sha256": "digest", "status": "ok", "code": "ok",
            "payload": {"queued": true, "store_fatal": {"id": "fatal", "code": "error"}},
        }))
        .unwrap();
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
    fn the_existing_native_writer_persists_one_post_tool_activity() {
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::thread;

        use crate::guard_store_cmd_vectors_tests::{build_database, dump};
        use crate::hook_evidence_writer_op::evaluate_hook_evidence_writer_request;
        use crate::resident_state::{
            ensure_private_directory, publish_state, runtime_digest, state_scope,
        };
        use crate::resident_transport::{
            admit_connection, drain_resident_workers, start_resident_workers,
        };

        let temporary = tempfile::tempdir().unwrap();
        let home = temporary.path().canonicalize().unwrap();
        let state = ensure_private_directory(&home.join("native-runtime"), true).unwrap();
        let vectors: Value = serde_json::from_str(include_str!(
            "../testdata/guard_store/command_activity_vectors.json"
        ))
        .unwrap();
        let scenario = vectors["scenarios"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == "record_basic")
            .unwrap();
        let database = home.join("guard.db");
        build_database(&database, &vectors, scenario);

        let digest = runtime_digest().unwrap();
        let scope = state_scope(&state, &digest).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let token = Arc::new([21; crate::AUTH_TOKEN_BYTES]);
        publish_state(
            &scope,
            1,
            std::process::id(),
            &digest,
            "loopback",
            listener.local_addr().unwrap().to_string(),
            token.as_slice(),
        )
        .unwrap();
        let deadline = Instant::now() + WRITER_TIMEOUT;
        let resident = thread::spawn(move || {
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("test resident accept failed: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            let admission = start_resident_workers(token, None);
            admit_connection(&admission, Box::new(stream)).unwrap();
            drain_resident_workers(admission);
        });

        let effect = json!({"method": "submit_post_tool_activity", "fields": {
            "harness": "claude-code",
            "event": "PostToolUseFailure",
            "payload": {"tool_name": "Bash", "tool_input": {"command": "pwd"}},
        }});
        let call =
            crate::daemon_edge::library::call_body("hook.dispatch_evidence", &effect).unwrap();
        let mut writer = Writer::new(home.to_str().unwrap(), "guard");
        let outcome = writer.submit(&call);
        resident.join().unwrap();

        let mut request = HookEvidenceWriterRequestV1 {
            schema: HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA.to_owned(),
            request_id: "check-transport".to_owned(),
            guard_home: home.to_str().unwrap().to_owned(),
            source: "guard".to_owned(),
            store_fatal_ack: None,
            action: HookEvidenceWriterActionV1::Stats,
        };
        let stats = evaluate_hook_evidence_writer_request(&request).unwrap();
        request.action = HookEvidenceWriterActionV1::Stop {
            timeout_seconds: 5.0,
        };
        let stopped = evaluate_hook_evidence_writer_request(&request).unwrap();
        assert!(matches!(outcome, Outcome::Complete));
        assert_eq!(
            crate::strict_json_value(&stats).unwrap()["payload"]["accepted"],
            1
        );
        assert_eq!(
            crate::strict_json_value(&stopped).unwrap()["payload"]["drained"],
            true
        );
        let connection = rusqlite::Connection::open(database).unwrap();
        let rows = dump(&connection, "command_activity", "activity_id");
        assert_eq!(rows.as_array().unwrap().len(), 1);
        assert_eq!(rows[0]["hook_phase"], "post_failure");
    }
}
