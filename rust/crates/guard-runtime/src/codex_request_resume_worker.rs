//! Derive bounded continuation evidence from an already completed retry.
//! Only the client projects evidence. The resident always returns the resume record.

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

pub(crate) fn project(bytes: &[u8], reply: &[u8], deadline: Instant) -> Option<Vec<u8>> {
    // Skip unrelated client operations without decoding their envelopes.
    if bytes.len() > CODEX_REQUEST_RESUME_MAX_BYTES
        || !std::str::from_utf8(bytes)
            .ok()?
            .contains("codex_request_resume")
        || Instant::now() >= deadline
    {
        return None;
    }
    let envelope = crate::strict_json_value(bytes).ok()?;
    if envelope["operation"] != "codex_request_resume" {
        return None;
    }
    let mut response = crate::strict_json_value(reply).ok()?;
    if response["schema"] != CODEX_REQUEST_RESUME_RESULT_SCHEMA
        || response["status"] != "ok"
        || response["code"] != "ok"
        || !response["payload"]["resume"].is_object()
        || response["payload"].get("error").is_some()
        || Instant::now() >= deadline
    {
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
    response["payload"]["worker_result"] = result(&response["payload"]["resume"]);
    serde_json::to_vec(&response).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_requires_the_bound_retry_reply() {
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
        let wire = serde_json::to_vec(&reply).unwrap();
        let projected = project(&bytes, &wire, deadline).unwrap();
        let value: Value = serde_json::from_slice(&projected).unwrap();
        assert_eq!(value["payload"]["resume"], resume);
        assert_eq!(value["payload"]["worker_result"]["status"], "resumed");
        assert!(project(&bytes, &wire, Instant::now()).is_none());
        reply["request_sha256"] = json!("sha256:wrong");
        assert!(project(&bytes, &serde_json::to_vec(&reply).unwrap(), deadline).is_none());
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
