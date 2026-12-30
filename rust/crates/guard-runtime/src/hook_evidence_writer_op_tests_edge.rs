//! Edge receipt and activity handoff through the resident writer.

use serde_json::{json, Value};

use super::{
    activity_rows, call, evaluate_hook_evidence_writer_request, store_home,
    HookEvidenceWriterRequestV1, HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA,
};

pub(crate) fn valid_receipt() -> Value {
    json!({
        "schema": "guard-native-hook-decision-receipt.v1",
        "version": 1,
        "authority": "rust",
        "decision_id": "bb33d535a63d051d5df12716d83cefab5b6eb9f368ff082d79c274e378c4319c",
        "request_id": "req.01jabc",
        "request_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "harness": "claude-code",
        "event_name": "PreToolUse",
        "payload_kind": "inline",
        "policy_generation": 7,
        "policy_digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "rule_digest": null,
        "runtime_identity": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "decision": "deny",
        "model_output_action": "not_applicable",
        "policy_action": "block",
        "observed_policy_action": "review",
        "reason_code": "native_command_policy_block",
        "workspace_bound": true,
        "source_ref_external_allowed": false,
        "reviewed_output_sha256": null,
        "observe_mode": false,
        "deadline_budget_ms": 750
    })
}

#[test]
fn a_final_pre_tool_activity_is_projected_by_the_resident() {
    let home = store_home("writer-op-final-pre", "record_basic");
    let answer = call(
        &home,
        json!({
            "action": "submit_final_pre_tool_activity",
            "harness": "claude-code",
            "payload": {
                "tool_name": "Bash",
                "tool_input": {"command": "echo example"},
            },
            "response": {"policy_action": "warn", "prompted": false},
            "receipt": valid_receipt(),
            "receipt_id": "bb33d535a63d051d5df12716d83cefab5b6eb9f368ff082d79c274e378c4319c",
            "settled": true,
        }),
    );
    assert_eq!(answer["status"], json!("ok"));
    assert_eq!(answer["payload"]["queued"], json!(true));
    assert_eq!(answer["payload"]["receipt_queued"], json!(true));

    assert_eq!(
        call(&home, json!({"action": "stop", "timeout_seconds": 10.0}))["payload"]["drained"],
        json!(true)
    );
    let rows = activity_rows(&home);
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["harness"], json!("claude-code"));
    assert_eq!(rows[0]["policy_action"], json!("warn"));
    assert_eq!(
        rows[0]["receipt_id"],
        json!("bb33d535a63d051d5df12716d83cefab5b6eb9f368ff082d79c274e378c4319c")
    );
}

#[test]
fn a_refused_final_receipt_does_not_queue_its_activity() {
    let home = store_home("writer-op-final-pre-invalid", "record_basic");
    let answer = call(
        &home,
        json!({
            "action": "submit_final_pre_tool_activity",
            "harness": "codex",
            "payload": {"tool_name": "Bash"},
            "response": {"policy_action": "warn"},
            "receipt": {"not": "a receipt"},
            "receipt_id": "decision-1",
            "settled": true,
        }),
    );
    assert_eq!(answer["payload"]["queued"], json!(false));
    assert_eq!(answer["payload"]["receipt_queued"], json!(false));
    call(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
    assert!(activity_rows(&home).as_array().unwrap().is_empty());
}

#[test]
fn the_edge_handoff_queues_each_part_once_and_links_the_recorded_receipt() {
    let home = store_home("writer-op-edge-handoff", "record_basic");
    let receipt = valid_receipt();
    let mut action = json!({
        "action": "submit_hook_edge_evidence",
        "receipt": receipt,
        "receipt_recorded": false,
        "activity": null,
        "activity_recorded": false,
    });
    // The unavailable path has just the receipt. A subsequent handoff can
    // still link its activity without resubmitting that receipt.
    assert_eq!(call(&home, action.clone())["payload"]["queued"], true);
    action["receipt_recorded"] = json!(true);
    action["activity"] = json!({
        "harness": "claude-code", "payload": {"tool_name": "Bash", "tool_input": {"command": "echo evidence"}},
        "response": {"policy_action": "warn"}, "settled": true,
    });
    assert_eq!(call(&home, action.clone())["payload"]["queued"], true);
    action["activity_recorded"] = json!(true);
    assert_eq!(call(&home, action)["payload"]["queued"], false);
    let stats = call(&home, json!({"action": "stats"}));
    assert_eq!(stats["payload"]["receipt_accepted"], 1);
    assert_eq!(
        call(&home, json!({"action": "stop", "timeout_seconds": 10.0}))["payload"]["drained"],
        true
    );
    let rows = activity_rows(&home);
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["receipt_id"], receipt["decision_id"]);
}

#[test]
fn a_daemon_post_tool_failure_is_persisted_with_the_failed_phase() {
    let home = store_home("writer-op-post-tool", "record_basic");
    let queued = call(
        &home,
        json!({
            "action": "submit_post_tool_activity",
            "harness": "claude-code",
            "event": "PostToolUseFailure",
            "payload": {"tool_name": "Bash", "tool_input": {"command": "pwd"}},
        }),
    );
    assert_eq!(queued["payload"]["queued"], json!(true));
    assert_eq!(
        call(&home, json!({"action": "stop", "timeout_seconds": 10.0}))["payload"]["drained"],
        json!(true)
    );
    let rows = activity_rows(&home);
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["hook_phase"], json!("post_failure"));
    assert_eq!(rows[0]["execution_status"], json!("unpaired_post"));
    assert_eq!(rows[0]["policy_action"], Value::Null);
}

#[test]
fn post_tool_edge_activity_is_recorded_even_when_its_receipt_is_refused() {
    for (tag, receipt, accepted) in [
        ("valid", valid_receipt(), true),
        ("invalid", json!({"invalid": true}), false),
    ] {
        let home = store_home(&format!("writer-op-post-tool-edge-{tag}"), "record_basic");
        let answer = call(
            &home,
            json!({
                "action": "submit_post_tool_activity",
                "harness": "claude-code",
                "event": "PostToolUse",
                "payload": {"tool_name": "Bash", "tool_input": {"command": "pwd"}, "exit_code": 1},
                "receipt": receipt,
            }),
        );
        assert_eq!(answer["payload"]["queued"], true);
        assert_eq!(answer["payload"]["receipt_queued"], accepted);
        let stats = call(&home, json!({"action": "stats"}));
        assert_eq!(stats["payload"]["receipt_accepted"], u64::from(accepted));
        assert_eq!(stats["payload"]["receipt_dropped"], u64::from(!accepted));
        assert_eq!(
            call(&home, json!({"action": "stop", "timeout_seconds": 10.0}))["payload"]["drained"],
            true
        );
        let rows = activity_rows(&home);
        assert_eq!(rows.as_array().unwrap().len(), 1);
        assert_eq!(rows[0]["hook_phase"], "post_failure");
    }
}

#[test]
fn post_tool_edge_records_a_receipt_without_resending_activity() {
    let home = store_home("writer-op-post-tool-receipt-only", "record_basic");
    let wire = json!({
        "schema": HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA,
        "request_id": "writer-op",
        "guard_home": home.to_string_lossy(),
        "source": "guard",
        "store_fatal_ack": null,
        "action": "submit_post_tool_activity",
        "receipt": valid_receipt(),
    });
    let request: HookEvidenceWriterRequestV1 = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(&request).unwrap(), wire);
    let answer: Value =
        serde_json::from_slice(&evaluate_hook_evidence_writer_request(&request).unwrap()).unwrap();
    assert_eq!(answer["payload"]["queued"], true);
    let stats = call(&home, json!({"action": "stats"}));
    assert_eq!(stats["payload"]["receipt_accepted"], 1);
    assert_eq!(
        call(&home, json!({"action": "stop", "timeout_seconds": 10.0}))["payload"]["drained"],
        true
    );
    assert!(activity_rows(&home).as_array().unwrap().is_empty());
}

#[test]
fn a_receipt_the_validator_refuses_is_not_queued() {
    let home = store_home("writer-op-receipt", "record_basic");
    let answer = call(
        &home,
        json!({
            "action": "submit_native_decision_receipt",
            "receipt": {"not": "a receipt"},
        }),
    );
    assert_eq!(answer["payload"]["queued"], json!(false));
    let stats = call(&home, json!({"action": "stats"}))["payload"].clone();
    assert_eq!(
        stats["receipt_dropped"],
        json!(1),
        "a refused receipt is a dropped receipt"
    );
    assert_eq!(stats["dropped"], json!(1));
    assert_eq!(stats["degraded"], json!(true));
    call(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
}
