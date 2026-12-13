use super::*;

fn envelope(fields: Value) -> Vec<u8> {
    envelope_for("hook_post_tool_single_evidence", fields)
}

fn envelope_for(operation: &str, fields: Value) -> Vec<u8> {
    let mut request = json!({
        "schema": HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA,
        "request_id": "evidence-1",
        "guard_home": "/example/guard",
        "source": "daemon",
        "store_fatal_ack": "fatal-1",
        "action": "submit_post_tool_activity",
    });
    request
        .as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    format!(r#"{{"operation": "{operation}", "request": {request}, "deadline_budget_ms": 5000}}"#)
        .into_bytes()
}

#[test]
fn launcher_selects_only_the_evidence_not_acknowledged_by_the_hook() {
    for (fields, action) in [
        (
            json!({
                "discovery_recorded": true,
                "harness": "codex",
                "event": "PostToolUse",
                "payload": {},
                "receipt": {"decision_id": "decision-1"},
            }),
            "submit_remaining_post_tool_activity",
        ),
        (
            json!({"discovery_recorded": false, "harness": "codex", "event": "PostToolUse", "payload": {}}),
            "submit_post_tool_activity",
        ),
        (
            json!({"discovery_recorded": true, "receipt": {"decision_id": "decision-1"}}),
            "submit_native_decision_receipt",
        ),
    ] {
        let input = envelope_for("hook_post_tool_evidence", fields);
        let logical = crate::strict_json_value(&input).unwrap();
        let submission = Submission::prepare(&input).unwrap().unwrap();
        let resident = crate::strict_json_value(&submission.payload).unwrap();
        let mut expected = logical["request"].clone();
        expected
            .as_object_mut()
            .unwrap()
            .remove("discovery_recorded");
        expected["action"] = json!(action);
        assert_eq!(resident["request"], expected);
        assert_eq!(
            submission.logical_digest,
            request_digest_with_limit(&logical["request"], MAX_REQUEST_BYTES).unwrap()
        );
        assert_eq!(
            submission.resident_digest,
            request_digest_with_limit(&expected, MAX_REQUEST_BYTES).unwrap()
        );
    }
    assert!(Submission::prepare(&envelope_for(
        "hook_post_tool_evidence",
        json!({"discovery_recorded": "true", "receipt": {}}),
    ))
    .is_err());
    assert!(Submission::prepare(&envelope(json!({
        "discovery_recorded": true,
        "receipt": {},
    })))
    .is_err());
}

#[test]
fn single_items_use_established_writer_actions_and_keep_the_ack() {
    let receipt_fields = json!({"receipt": {"decision_id": "decision-1"}});
    let activity_fields = json!({"harness": "codex", "event": "PostToolUse", "payload": {}});
    for (fields, action) in [
        (receipt_fields, "submit_native_decision_receipt"),
        (activity_fields, "submit_post_tool_activity"),
    ] {
        let input = envelope(fields.clone());
        let submission = Submission::prepare(&input).unwrap().unwrap();
        let logical = crate::strict_json_value(&input).unwrap();
        let resident = crate::strict_json_value(&submission.payload).unwrap();
        assert_eq!(resident["operation"], "hook_evidence_writer");
        assert_eq!(resident["deadline_budget_ms"], 5000);
        let mut expected = logical["request"].clone();
        expected["action"] = json!(action);
        assert_eq!(resident["request"], expected);
        assert_eq!(
            submission.logical_digest,
            request_digest_with_limit(&logical["request"], MAX_REQUEST_BYTES).unwrap()
        );
        assert_eq!(
            submission.resident_digest,
            request_digest_with_limit(&expected, MAX_REQUEST_BYTES).unwrap()
        );
    }

    assert!(Submission::prepare(&envelope(json!({}))).is_err());
    assert!(Submission::prepare(&envelope(json!({
        "receipt": {}, "harness": "codex", "event": "PostToolUse", "payload": {}
    })))
    .is_err());
}

#[test]
fn the_reply_is_rebound_only_after_the_resident_digest_and_id_match() {
    let submission = Submission::prepare(&envelope(json!({"receipt": {}})))
        .unwrap()
        .unwrap();
    let mut reply = json!({
        "schema": HOOK_EVIDENCE_WRITER_RESULT_SCHEMA,
        "request_id": submission.request_id,
        "request_sha256": submission.resident_digest,
        "status": "ok",
        "code": "ok",
        "payload": {"queued": true, "store_fatal": {"id": "fatal-2", "code": "native_guard_store_sqlite_io"},
            "policy_mutations": 2},
    });
    let rebound = submission
        .bind_reply(&crate::encode_response(&reply).unwrap())
        .unwrap();
    let decoded = crate::strict_json_value(&rebound).unwrap();
    assert_eq!(decoded["payload"], reply["payload"]);
    assert_eq!(decoded["request_sha256"], submission.logical_digest);
    let mut malformed = reply.clone();
    malformed["payload"]["queued"] = Value::Null;
    assert!(submission
        .bind_reply(&crate::encode_response(&malformed).unwrap())
        .is_err());
    reply["request_sha256"] = json!(submission.logical_digest);
    assert!(submission
        .bind_reply(&crate::encode_response(&reply).unwrap())
        .is_err());
    reply["request_sha256"] = json!(submission.resident_digest);
    reply["request_id"] = json!("other-request");
    assert!(submission
        .bind_reply(&crate::encode_response(&reply).unwrap())
        .is_err());
    assert!(submission
        .bind_reply(br#"{"error":"native_request_schema_unsupported"}"#)
        .is_err());
}
#[test]
fn recording_post_tool_requests_keep_transport_failures_out_of_replay() {
    assert!(may_record_post_tool(
        br#"{"schema":"guard-hook-edge-client.v1","post_tool_evidence_ack":true}"#,
    ));
    assert!(!may_record_post_tool(
        br#"{"schema":"guard-hook-edge-client.v1","record_activity":true}"#,
    ));
    assert!(may_record_post_tool(
        br#"{"operation":"hook_direct","request":{"payload":{"hook_event_name":"PostToolUse"}}}"#,
    ));
    assert!(!may_record_post_tool(
        br#"{"operation":"hook_direct","request":{"payload":{"hook_event_name":"PreToolUse"}}}"#,
    ));
}
