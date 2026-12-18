//! Derive bounded continuation evidence from an already completed retry.
//! Worker calls return evidence only. Older retry callers use client projection.

use guard_contracts::{
    CodexRequestResumeRequestV1, CODEX_REQUEST_RESUME_MAX_BYTES,
    CODEX_REQUEST_RESUME_REQUEST_SCHEMA, CODEX_REQUEST_RESUME_RESULT_SCHEMA,
};
use serde_json::{json, Value};
use std::time::Instant;

use crate::guard_store_json::py_strip;
use crate::package_authority_op::request_digest_with_limit;

use crate::codex_request_resume_op::{retry, Call, Outcome, Send};
use crate::continuation_authority_op::{application::worker_allowed, public::evidence_id};
use crate::guard_store_db::{StoreError, StoreResult};

const INVALID: &str = "native_codex_request_resume_invalid";

pub(crate) fn validate(request: &CodexRequestResumeRequestV1) -> Result<(), &'static str> {
    match (request.call.as_str(), request.worker_offer.as_ref()) {
        ("worker", Some(offer))
            if !request.force
                && worker_allowed(offer, &json!(request.action))
                && crate::codex_hook_manifest_iso_time::canonical_aware_iso_datetime(
                    &request.now,
                )
                .is_some() =>
        {
            Ok(())
        }
        ("worker", _) | (_, Some(_)) => Err(INVALID),
        _ => Ok(()),
    }
}

pub(crate) fn execute(
    request: &CodexRequestResumeRequestV1,
    connection: &rusqlite::Connection,
    call: &Call<'_>,
    send: &Send<'_>,
) -> StoreResult<Outcome> {
    let offer = request
        .worker_offer
        .as_ref()
        .ok_or(StoreError::Invalid(INVALID))?;
    // Acquire entropy before sending. Never reissue a send to recover evidence.
    let id = evidence_id().map_err(StoreError::Invalid)?;
    let matches = |thread: &str| {
        offer["opaque_target_id"]
            == crate::codex_request_resume_live::opaque_target("codex", py_strip(thread))
    };
    if crate::codex_request_resume_store::resume(connection, call.request_id)?
        .as_ref()
        .and_then(|resume| resume["thread_id"].as_str())
        .is_some_and(|thread| !matches(thread))
    {
        return Ok(Outcome::Refused("resume_not_supported"));
    }
    let bound = |metadata: &serde_json::Map<String, Value>| {
        crate::cloud_request_text::first_optional_string(
            metadata,
            &crate::codex_thread_continue_op::TARGET_THREAD_ID_KEYS,
        )
        .is_some_and(matches)
    };
    if !crate::codex_request_resume_store::codex_operation(connection, call.request_id)?
        .as_ref()
        .and_then(|operation| operation["metadata"].as_object())
        .is_some_and(bound)
    {
        return Ok(Outcome::Refused("resume_not_supported"));
    }
    // Recheck the exact metadata consumed by the send after the store update.
    let bound_send = |action: &str, metadata: &serde_json::Map<String, Value>| {
        match crate::cloud_request_text::first_optional_string(
            metadata,
            &crate::codex_thread_continue_op::THREAD_ID_KEYS,
        ) {
            Some(thread) if bound(metadata) && matches(thread) => send(action, metadata),
            None => Value::Null,
            _ => json!({"status":"failed","reason":"session_target_changed"}),
        }
    };
    let fields = match retry(connection, call, false, Some("allow"), &bound_send)? {
        Outcome::Resume(Some(resume))
            if resume["status"] != "already_sent"
                || resume["thread_id"].as_str().is_some_and(matches) =>
        {
            result(&resume)
        }
        _ => json!({"status":"failed","reason":"codex_app_server_failed"}),
    };
    Ok(Outcome::Worker(json!({
        "correlation_id":offer["correlation_id"], "capability":offer["capability"],
        "status":fields["status"], "reason":fields["reason"],
        "completed_at":call.now, "evidence_id":id,
    })))
}

fn result(resume: &Value) -> Value {
    let field = |name: &str| {
        resume[name]
            .as_str()
            .map(py_strip)
            .filter(|s| !s.is_empty())
    };
    if field("status") == Some("in_progress") {
        return json!({"status":"failed","reason":"codex_app_server_unconfirmed"});
    }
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
