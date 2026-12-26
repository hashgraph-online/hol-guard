//! The launcher translates post-tool evidence to the writer wire and binds its reply.

use serde_json::{json, Value};

use crate::hook_evidence_writer_op::{
    HookEvidenceWriterActionV1, HookEvidenceWriterRequestV1, HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA,
    HOOK_EVIDENCE_WRITER_RESULT_SCHEMA, MAX_REQUEST_BYTES,
};
use crate::package_authority_op::request_digest_with_limit;

const INVALID: &str = "native_hook_evidence_writer_invalid";

/// An edge or direct review may have submitted post-tool evidence before replying.
pub(super) fn may_record_post_tool(payload: &[u8]) -> bool {
    let direct = payload.starts_with(br#"{"operation": "hook_direct", "#)
        || payload.starts_with(br#"{"operation":"hook_direct","#);
    let edge = payload.starts_with(br#"{"schema": "guard-hook-edge-client.v1", "#)
        || payload.starts_with(br#"{"schema":"guard-hook-edge-client.v1","#);
    if !direct && !edge {
        return false;
    }
    let Ok(value) = crate::strict_json_value(payload) else {
        return false;
    };
    if edge {
        return value["post_tool_evidence_ack"] == true;
    }
    value["request"]["payload"]
        .as_object()
        .is_some_and(|payload| {
            crate::hook_payload_facts_op::availability_response(payload)["event_name"]
                == "PostToolUse"
        })
}

pub(super) struct Submission {
    pub(super) payload: Vec<u8>,
    request_id: String,
    logical_digest: String,
    resident_digest: String,
}

impl Submission {
    pub(super) fn prepare(payload: &[u8]) -> Result<Option<Self>, String> {
        // The client-only envelope emitted by native_execution puts the
        // operation first. Keep the ordinary request path off this JSON parse.
        let single = payload.starts_with(br#"{"operation": "hook_post_tool_single_evidence", "#)
            || payload.starts_with(br#"{"operation":"hook_post_tool_single_evidence","#);
        let grouped = payload.starts_with(br#"{"operation": "hook_post_tool_evidence", "#)
            || payload.starts_with(br#"{"operation":"hook_post_tool_evidence","#);
        let resume = payload.starts_with(br#"{"operation": "hook_post_tool_resume", "#)
            || payload.starts_with(br#"{"operation":"hook_post_tool_resume","#);
        if !single && !grouped && !resume {
            return Ok(None);
        }
        if payload.len() > MAX_REQUEST_BYTES {
            return Err(INVALID.to_owned());
        }
        let mut envelope = crate::strict_json_value(payload)?;
        let value = envelope
            .get_mut("request")
            .ok_or_else(|| INVALID.to_owned())?;
        let mut request: HookEvidenceWriterRequestV1 =
            crate::strict_json::from_value(value.take()).map_err(|_| INVALID.to_owned())?;
        if request.schema != HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA
            || request.request_id.is_empty()
            || request.guard_home.is_empty()
        {
            return Err(INVALID.to_owned());
        }
        let logical_digest = request_digest_with_limit(&request, MAX_REQUEST_BYTES)
            .map_err(|_| INVALID.to_owned())?;
        request.action = match request.action {
            HookEvidenceWriterActionV1::SubmitPostToolActivity(activity) => activity
                .into_submission(grouped || resume, resume)
                .ok_or_else(|| INVALID.to_owned())?,
            action @ HookEvidenceWriterActionV1::SubmitRemainingPostToolActivity(_) if grouped => {
                action
            }
            _ => return Err(INVALID.to_owned()),
        };
        let resident_digest = request_digest_with_limit(&request, MAX_REQUEST_BYTES)
            .map_err(|_| INVALID.to_owned())?;
        let request_id = request.request_id.clone();
        *value = serde_json::to_value(request).map_err(|_| INVALID.to_owned())?;
        envelope["operation"] = json!("hook_evidence_writer");
        let payload = serde_json::to_vec(&envelope).map_err(|_| INVALID.to_owned())?;
        if payload.len() > MAX_REQUEST_BYTES {
            return Err(INVALID.to_owned());
        }
        Ok(Some(Self {
            payload,
            request_id,
            logical_digest,
            resident_digest,
        }))
    }

    pub(super) fn bind_reply(&self, reply: &[u8]) -> Result<Vec<u8>, String> {
        let mut value = crate::strict_json_value(reply)?;
        if value["schema"] != HOOK_EVIDENCE_WRITER_RESULT_SCHEMA
            || value["request_id"] != self.request_id
            || value["request_sha256"] != self.resident_digest
            || !value["payload"].is_object()
            || !matches!(value["status"].as_str(), Some("ok" | "error"))
            || (value["status"] == "ok"
                && (value["code"] != "ok" || !value["payload"]["queued"].is_boolean()))
        {
            return Err("native_evidence_submission_uncertain".to_owned());
        }
        value["request_sha256"] = Value::String(self.logical_digest.clone());
        crate::encode_response(&value)
    }
}

#[cfg(test)]
#[path = "managed_resident_evidence_route_tests.rs"]
mod tests;
