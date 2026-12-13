//! Derive bounded continuation evidence from an already completed retry.
//! The client may see an older resident's reply. Never repeat the send.

use guard_contracts::{
    CodexRequestResumeRequestV1, CODEX_REQUEST_RESUME_MAX_BYTES,
    CODEX_REQUEST_RESUME_REQUEST_SCHEMA, CODEX_REQUEST_RESUME_RESULT_SCHEMA,
};
use serde_json::{json, Value};
use std::time::Instant;

use crate::guard_store_json::py_strip;
use crate::package_authority_op::request_digest_with_limit;

fn result(resume: &Value) -> Value {
    let field = |name: &str| {
        resume[name]
            .as_str()
            .map(py_strip)
            .filter(|s| !s.is_empty())
    };
    let status = match field("status") {
        Some("sent") => "resumed",
        Some("already_sent") => "already_resumed",
        Some("skipped") => "manual_retry_required",
        _ => "failed",
    };
    let reason: String = field("reason")
        .unwrap_or("codex_app_server_unconfirmed")
        .chars()
        .take(128)
        .collect();
    json!({"status":status,"reason":reason})
}

pub(crate) fn payload(request: &CodexRequestResumeRequestV1, resume: Option<Value>) -> Value {
    let mut payload = json!({"resume":resume});
    if request.call == "retry" && payload["resume"].is_object() {
        payload["worker_result"] = result(&payload["resume"]);
    }
    payload
}

pub(crate) fn legacy_reply(bytes: &[u8], response: &Value, deadline: Instant) -> Option<Vec<u8>> {
    if response["schema"] != CODEX_REQUEST_RESUME_RESULT_SCHEMA
        || response["status"] != "ok"
        || response["code"] != "ok"
        || !response["payload"]["resume"].is_object()
        || response["payload"].get("worker_result").is_some()
        || response["payload"].get("error").is_some()
        || Instant::now() >= deadline
    {
        return None;
    }
    let envelope = crate::strict_json_value(bytes).ok()?;
    if envelope["operation"] != "codex_request_resume" {
        return None;
    }
    let request: CodexRequestResumeRequestV1 =
        serde_json::from_value(envelope["request"].clone()).ok()?;
    if request.schema != CODEX_REQUEST_RESUME_REQUEST_SCHEMA
        || request.call != "retry"
        || response["request_id"] != request.request_id
        || response["request_sha256"]
            != request_digest_with_limit(&request, CODEX_REQUEST_RESUME_MAX_BYTES).ok()?
    {
        return None;
    }
    let mut answer = response.clone();
    answer["payload"]["worker_result"] = result(&response["payload"]["resume"]);
    serde_json::to_vec(&answer).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_older_reply_must_match_the_retry_before_projection() {
        let request: CodexRequestResumeRequestV1 = serde_json::from_value(json!({
            "schema": CODEX_REQUEST_RESUME_REQUEST_SCHEMA, "call": "retry",
            "request_id": "worker", "approval_request_id": "approval",
            "store_path": "/unused/guard.db", "guard_home": "/unused",
            "busy_timeout_ms": 100, "timeout_ms": 500,
            "now": "2026-10-01T00:00:00Z"
        }))
        .unwrap();
        let bytes = serde_json::to_vec(&json!({
            "operation": "codex_request_resume", "request": request
        }))
        .unwrap();
        let resume = json!({"status":"sent","reason":"accepted"});
        let mut reply = json!({
            "schema": CODEX_REQUEST_RESUME_RESULT_SCHEMA, "status":"ok", "code":"ok",
            "request_id": request.request_id,
            "request_sha256": request_digest_with_limit(&request,CODEX_REQUEST_RESUME_MAX_BYTES).unwrap(),
            "payload":{"resume":resume}
        });
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let projected = legacy_reply(&bytes, &reply, deadline).unwrap();
        let value: Value = serde_json::from_slice(&projected).unwrap();
        assert_eq!(value["payload"], payload(&request, Some(resume)));
        assert_eq!(value["payload"]["worker_result"]["status"], "resumed");
        assert!(legacy_reply(&bytes, &value, deadline).is_none());
        assert!(legacy_reply(&bytes, &reply, Instant::now()).is_none());
        reply["request_sha256"] = json!("sha256:wrong");
        assert!(legacy_reply(&bytes, &reply, deadline).is_none());
    }

    #[test]
    fn worker_evidence_never_copies_chat_metadata() {
        for (raw, expected) in [
            (" sent ", "resumed"),
            ("already_sent", "already_resumed"),
            ("skipped", "manual_retry_required"),
            ("unknown", "failed"),
        ] {
            let resume = json!({"status":raw, "reason":"é".repeat(129), "thread_id":"private"});
            assert_eq!(
                result(&resume),
                json!({"status":expected,"reason":"é".repeat(128)})
            );
        }
        assert_eq!(
            result(&json!({"reason":"  "})),
            json!({
                "status":"failed", "reason":"codex_app_server_unconfirmed"
            })
        );
    }
}
