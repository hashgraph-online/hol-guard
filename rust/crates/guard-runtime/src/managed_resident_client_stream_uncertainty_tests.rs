//! Exercise the actual managed stream response and framing, without a resident.
use std::io::Cursor;

use guard_contracts::{
    GuardStoreRequestV1, GuardStoreResultV1, GUARD_STORE_REQUEST_SCHEMA, GUARD_STORE_RESULT_SCHEMA,
};
use serde_json::{json, Value};

use super::{dispatch_response, read_frame, write_frame};
use crate::managed_resident::EVIDENCE_SUBMISSION_UNCERTAIN;

const EXACT_MARKER: &[u8] =
    br#"{"error":"native_evidence_submission_uncertain","retryable":false}"#;
const REDACTED: &[u8] = br#"{"error":"native_request_invalid_json","retryable":false}"#;

fn verification() -> Value {
    json!({
        "operation": "guard_store",
        "deadline_budget_ms": 500,
        "request": {
            "schema": GUARD_STORE_REQUEST_SCHEMA,
            "request_id": "guard-store-synthetic",
            "store_path": "/synthetic/store.sqlite3",
            "guard_home": "/synthetic",
            "method": "verify_workspace_fix_proposals",
            "source": "local",
            "busy_timeout_ms": 500,
            "args": {
                "codebase_key": "synthetic-codebase",
                "worktree_key": "synthetic-worktree",
                "now_ms": 1000,
            },
        },
    })
}

fn framed(response: &[u8]) -> Vec<u8> {
    let mut wire = Vec::new();
    write_frame(&mut wire, response).unwrap();
    assert_eq!(wire[..4], (response.len() as u32).to_be_bytes());
    let mut input = Cursor::new(wire);
    let read = read_frame(&mut input).unwrap().unwrap();
    assert_eq!(read_frame(&mut input).unwrap(), None);
    read
}

fn local_error(payload: &[u8], error: &str) -> (Vec<u8>, bool) {
    let (response, exit) = dispatch_response(payload, Err(error.to_owned()));
    (framed(&response), exit)
}

#[test]
fn workspace_verification_uncertain_delivery_keeps_the_exact_terminal_wire_marker() {
    let payload = serde_json::to_vec(&verification()).unwrap();
    let (response, exit) = local_error(&payload, EVIDENCE_SUBMISSION_UNCERTAIN);
    assert_eq!(response, EXACT_MARKER);
    assert!(!crate::resident_protocol::is_retryable_refusal(&response));
    assert!(!exit, "the persistent stream still serves other calls");
}

#[test]
fn other_operations_and_malformed_workspace_requests_keep_generic_redaction() {
    let mut wrong_operation = verification();
    wrong_operation["operation"] = json!("runner_authority");
    let mut prepare = verification();
    prepare["request"]["method"] = json!("prepare_codex_live_decision");
    let mut pending = verification();
    pending["request"]["method"] = json!("workspace_fix_verification_pending");
    let mut unknown = verification();
    unknown["request"]["method"] = json!("unknown_method");
    let mut schema = verification();
    schema["request"]["schema"] = json!("unknown");
    let mut missing_request = verification();
    missing_request.as_object_mut().unwrap().remove("request");
    let mut missing_id = verification();
    missing_id["request"]
        .as_object_mut()
        .unwrap()
        .remove("request_id");
    let mut missing_args = verification();
    missing_args["request"]["args"]
        .as_object_mut()
        .unwrap()
        .remove("now_ms");
    let mut extra_args = verification();
    extra_args["request"]["args"]["unknown"] = json!("not public");
    let mut wrong_args = verification();
    wrong_args["request"]["args"]["now_ms"] = json!("not an integer");
    let mut bad_budget = verification();
    bad_budget["deadline_budget_ms"] = json!(0);
    let mut extra_envelope = verification();
    extra_envelope["unknown"] = json!("not public");
    let mut empty_source = verification();
    empty_source["request"]["source"] = json!("");
    let mut too_large_busy = verification();
    too_large_busy["request"]["busy_timeout_ms"] =
        json!(crate::guard_store_op::MAX_BUSY_TIMEOUT_MS + 1);
    for payload in [
        wrong_operation,
        prepare,
        pending,
        unknown,
        schema,
        missing_request,
        missing_id,
        missing_args,
        extra_args,
        wrong_args,
        bad_budget,
        extra_envelope,
        empty_source,
        too_large_busy,
    ] {
        let bytes = serde_json::to_vec(&payload).unwrap();
        let (response, exit) = local_error(&bytes, EVIDENCE_SUBMISSION_UNCERTAIN);
        assert_eq!(response, REDACTED);
        assert!(!exit);
    }
    // Strict JSON rejects duplicate keys, trailing data and invalid syntax.
    let valid = serde_json::to_string(&verification()).unwrap();
    let duplicate_operation = format!("{{\"operation\":\"guard_store\",{}", &valid[1..]);
    let duplicate_method = valid.replace(
        "\"method\":\"verify_workspace_fix_proposals\"",
        "\"method\":\"unknown_method\",\"method\":\"verify_workspace_fix_proposals\"",
    );
    let trailing = format!("{valid} null");
    for bytes in [
        duplicate_operation.as_bytes(),
        duplicate_method.as_bytes(),
        trailing.as_bytes(),
        b"{invalid",
        b"null",
    ] {
        assert_eq!(
            local_error(bytes, EVIDENCE_SUBMISSION_UNCERTAIN).0,
            REDACTED
        );
    }
}

#[test]
fn valid_request_does_not_whitelist_an_arbitrary_local_error() {
    let bytes = serde_json::to_vec(&verification()).unwrap();
    for error in [
        "native_request_invalid_json",
        "native_client_auth_nonce_failed",
        "native_resident_live_request_failed:native_client_response_read_failed",
        "native_evidence_submission_uncertain:private",
        "private path or message must not be returned",
    ] {
        let (response, exit) = local_error(&bytes, error);
        assert_eq!(
            response,
            crate::resident_protocol::safe_error_response(error, false)
        );
        assert_ne!(response, EXACT_MARKER);
        assert!(!exit);
    }
}

#[test]
fn received_peer_frames_are_unchanged_and_lifecycle_errors_still_exit() {
    let payload = serde_json::to_vec(&verification()).unwrap();
    let request: GuardStoreRequestV1 =
        crate::strict_json::from_value(verification()["request"].clone()).unwrap();
    let request_digest = crate::guard_store_op::request_digest(&request).unwrap();
    // A completed bound response is unchanged, including an explicit
    // old-resident unknown-method refusal.
    for (status, code, result) in [
        ("ok", "ok", json!(false)),
        (
            "error",
            "native_guard_store_invalid",
            json!({"message": "native_guard_store_method_unknown"}),
        ),
    ] {
        let reply = serde_json::to_vec(&GuardStoreResultV1 {
            schema: GUARD_STORE_RESULT_SCHEMA.to_owned(),
            request_id: request.request_id.clone(),
            request_sha256: request_digest.clone(),
            status: status.to_owned(),
            code: code.to_owned(),
            payload: Some(result),
            outbox_generation: None,
        })
        .unwrap();
        let (response, exit) = dispatch_response(&payload, Ok(reply.clone()));
        assert_eq!(framed(&response), reply);
        assert!(!exit);
    }
    // Ordinary peer errors stay their original bytes: not a local error.
    let peer = br#"{"error":"native_request_invalid_json","retryable":false}"#;
    let (response, exit) = dispatch_response(&payload, Ok(peer.to_vec()));
    assert_eq!(framed(&response), peer);
    assert!(!exit);
    for error in [
        "native_resident_update_in_progress",
        "native_resident_runtime_identity_mismatch",
    ] {
        let (response, exit) = local_error(&payload, error);
        assert!(exit);
        assert_eq!(
            response,
            crate::resident_protocol::safe_error_response(error, false)
        );
    }
}

#[test]
fn peer_cannot_supply_the_local_verification_uncertainty_marker() {
    let payload = serde_json::to_vec(&verification()).unwrap();
    for peer in [
        EXACT_MARKER,
        br#" { "retryable" : false, "error" : "native_evidence_submission_uncertain" } "#,
    ] {
        let (response, exit) = dispatch_response(&payload, Ok(peer.to_vec()));
        assert_eq!(framed(&response), REDACTED);
        assert!(!exit);
    }
    // A malformed verification request cannot turn a peer marker into
    // local provenance either.
    let mut bad = verification();
    bad["request"]["args"]["now_ms"] = json!("not an integer");
    let bytes = serde_json::to_vec(&bad).unwrap();
    let (response, exit) = dispatch_response(&bytes, Ok(EXACT_MARKER.to_vec()));
    assert_eq!(framed(&response), REDACTED);
    assert!(!exit);

    // Nonmarker peer bytes, including a bound result and an invalid marker
    // that the host's strict parser refuses, stay unchanged.
    let nonmarkers: &[&[u8]] = &[
        br#"{"schema":"guard-store-result.v1","code":"native_evidence_submission_uncertain"}"#,
        br#"{"error":"native_evidence_submission_uncertain","retryable":0}"#,
        br#"{"error":"native_evidence_submission_uncertain","retryable":false,"retryable":false}"#,
    ];
    for &peer in nonmarkers {
        let (response, exit) = dispatch_response(&payload, Ok(peer.to_vec()));
        assert_eq!(framed(&response), peer);
        assert!(!exit);
    }
    let mut oversized = EXACT_MARKER.to_vec();
    oversized.extend_from_slice(&[b' '; 129]);
    let (response, exit) = dispatch_response(&payload, Ok(oversized.clone()));
    assert_eq!(framed(&response), oversized);
    assert!(!exit);

    // Other operation dispatches retain the exact prior peer wire behavior.
    let mut other = verification();
    other["request"]["method"] = json!("prepare_codex_live_decision");
    let bytes = serde_json::to_vec(&other).unwrap();
    let (response, exit) = dispatch_response(&bytes, Ok(EXACT_MARKER.to_vec()));
    assert_eq!(framed(&response), EXACT_MARKER);
    assert!(!exit);
}
