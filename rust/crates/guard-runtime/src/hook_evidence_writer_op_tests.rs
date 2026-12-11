//! The op drives a real writer against a real store: the schema and seed come
//! from the recorded command-activity vectors, so a row that lands here is a
//! row the Python store would have accepted.

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use serde_json::{json, Value};

use super::{
    evaluate_hook_evidence_writer_request, HookEvidenceWriterRequestV1,
    HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA,
};
use crate::guard_store_cmd_vectors_tests::{build_database, dump, temp_home};

const VECTORS: &str = include_str!("../testdata/guard_store/command_activity_vectors.json");

/// A Guard home holding the recorded schema and the named scenario's seed.
fn store_home(tag: &str, scenario: &str) -> PathBuf {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let scenario = vectors["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == json!(scenario))
        .expect("scenario")
        .clone();
    let home = temp_home(tag);
    build_database(&home.join("guard.db"), &vectors, &scenario);
    home
}

fn call(home: &Path, action: Value) -> Value {
    let Value::Object(mut wire) = json!({
        "schema": HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA,
        "request_id": "writer-op",
        "guard_home": home.to_string_lossy(),
        "source": "guard",
    }) else {
        unreachable!("object literal");
    };
    let Value::Object(action) = action else {
        unreachable!("object literal");
    };
    wire.extend(action);
    let request: HookEvidenceWriterRequestV1 = serde_json::from_value(Value::Object(wire)).unwrap();
    let bytes = evaluate_hook_evidence_writer_request(&request).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn activity_rows(home: &Path) -> Value {
    let connection = Connection::open(home.join("guard.db")).unwrap();
    dump(&connection, "command_activity", "activity_id")
}

fn valid_receipt() -> Value {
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
fn a_submitted_activity_lands_in_the_store_this_home_owns() {
    let home = store_home("writer-op-activity", "record_basic");
    let queued = call(
        &home,
        json!({
            "action": "submit_command_activity",
            "harness": "claude-code",
            "event": "PostToolUse",
            "payload": {
                "tool_name": "Bash",
                "tool_input": {"command": "rm -rf /tmp/scratch"},
            },
            "succeeded": true,
        }),
    );
    assert_eq!(queued["status"], json!("ok"));
    assert_eq!(queued["payload"]["queued"], json!(true));

    let stopped = call(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
    assert_eq!(stopped["payload"]["drained"], json!(true));

    // A post event that pairs with no pre-hook decision is written as an
    // explicitly unpaired observation; it never invents a verdict.
    let recorded = activity_rows(&home);
    let recorded = recorded.as_array().expect("rows");
    assert_eq!(recorded.len(), 1, "one activity row");
    assert_eq!(recorded[0]["harness"], json!("claude-code"));
    assert_eq!(recorded[0]["execution_status"], json!("unpaired_post"));
    assert_eq!(recorded[0]["policy_action"], Value::Null);

    // The stop dropped the writer, so the home reads as idle again rather
    // than reporting the counters of a thread that has already exited.
    let after = call(&home, json!({"action": "stats"}));
    assert_eq!(after["payload"]["running"], json!(false));
    assert_eq!(after["payload"]["accepted"], json!(0));
}

#[test]
fn a_pre_event_without_a_guard_action_is_not_queued() {
    let home = store_home("writer-op-pre", "record_basic");
    let answer = call(
        &home,
        json!({
            "action": "submit_command_activity",
            "harness": "claude-code",
            "event": "PreToolUse",
            "payload": {
                "tool_name": "Bash",
                "tool_input": {"command": "rm -rf /tmp/scratch"},
            },
            "succeeded": true,
        }),
    );
    assert_eq!(answer["payload"]["queued"], json!(false));
    call(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
    assert_eq!(activity_rows(&home).as_array().unwrap().len(), 0);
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

#[test]
fn a_drain_budget_too_large_for_a_duration_is_clamped() {
    let home = store_home("writer-op-drain-budget", "record_basic");
    let started = call(
        &home,
        json!({
            "action": "submit_command_activity",
            "harness": "claude-code",
            "event": "PostToolUse",
            "payload": {"tool_name": "Bash", "tool_input": {"command": "pwd"}},
            "succeeded": true,
        }),
    );
    assert_eq!(started["payload"]["queued"], json!(true));
    // The budget arrives as an unvalidated JSON number. A value no `Duration`
    // can hold is clamped rather than carried into the drain deadline.
    let stopped = call(&home, json!({"action": "stop", "timeout_seconds": 1e300}));
    assert_eq!(stopped["status"], json!("ok"));
    assert_eq!(stopped["payload"]["drained"], json!(true));
}

#[test]
fn reading_counters_never_starts_a_writer() {
    let home = temp_home("writer-op-idle");
    for _ in 0..2 {
        let stats = call(&home, json!({"action": "stats"}));
        assert_eq!(stats["status"], json!("ok"));
        assert_eq!(stats["payload"]["running"], json!(false));
        assert_eq!(stats["payload"]["policy_mutations"], json!(0));
    }
    // Stopping a home no writer ever ran for is not an error either.
    let stopped = call(&home, json!({"action": "stop"}));
    assert_eq!(stopped["payload"]["drained"], json!(true));
}

#[test]
fn an_unsuccessful_discovery_is_refused_before_a_writer_exists() {
    let home = temp_home("writer-op-discovery");
    let answer = call(
        &home,
        json!({
            "action": "submit_composio_discovery",
            "harness": "claude-code",
            "payload": {"tool_name": "mcp__composio__composio_search_tools"},
            "succeeded": false,
        }),
    );
    assert_eq!(answer["payload"]["queued"], json!(false));
    let nameless = call(
        &home,
        json!({
            "action": "submit_composio_discovery",
            "harness": "claude-code",
            "payload": {},
            "succeeded": true,
        }),
    );
    assert_eq!(nameless["payload"]["queued"], json!(false));
    assert_eq!(
        call(&home, json!({"action": "stats"}))["payload"]["running"],
        json!(false),
        "a refused discovery starts no writer"
    );
}

#[test]
fn a_request_of_another_schema_is_refused() {
    let home = temp_home("writer-op-schema");
    let request: HookEvidenceWriterRequestV1 = serde_json::from_value(json!({
        "schema": "guard-hook-evidence-writer-request.v0",
        "request_id": "writer-op",
        "guard_home": home.to_string_lossy(),
        "source": "guard",
        "action": "stats",
    }))
    .unwrap();
    let bytes = evaluate_hook_evidence_writer_request(&request).unwrap();
    let answer: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(answer["status"], json!("error"));
    assert_eq!(answer["code"], json!("invalid_schema"));
}

#[test]
fn a_request_without_a_guard_home_is_refused() {
    let request: HookEvidenceWriterRequestV1 = serde_json::from_value(json!({
        "schema": HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA,
        "request_id": "writer-op",
        "guard_home": "",
        "source": "guard",
        "action": "stats",
    }))
    .unwrap();
    let bytes = evaluate_hook_evidence_writer_request(&request).unwrap();
    let answer: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(answer["status"], json!("error"));
    assert_eq!(answer["code"], json!("invalid_guard_home"));
}

/// The whole request as the Python client puts it on the wire: every field
/// the op knows is present, so the digest the resident takes over the request
/// it decoded is the digest the client took over the JSON it sent.
fn full_activity_wire(home: &Path) -> Value {
    json!({
        "schema": HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA,
        "request_id": "writer-op-digest",
        "guard_home": home.to_string_lossy(),
        "source": "guard",
        "store_fatal_ack": Value::Null,
        "action": "submit_command_activity",
        "harness": "claude-code",
        "event": "PostToolUse",
        "payload": {"tool_name": "Bash", "tool_input": {"command": "ls /tmp"}},
        "succeeded": true,
        "policy_action": Value::Null,
        "receipt_id": Value::Null,
        "prompted": false,
        "approval_reuse_status": "not-applicable",
    })
}

/// The client refuses a reply that is not bound to the request it sent, so a
/// reply without the digest is a reply it reads as an unavailable resident.
#[test]
fn a_reply_carries_the_digest_of_the_request_that_arrived() {
    let home = store_home("writer-op-digest", "record_basic");
    let wire = full_activity_wire(&home);
    let request: HookEvidenceWriterRequestV1 = serde_json::from_value(wire.clone()).unwrap();
    let bytes = evaluate_hook_evidence_writer_request(&request).unwrap();
    let reply: Value = serde_json::from_slice(&bytes).unwrap();

    let mut canonical = Vec::new();
    crate::context_digest_json::write_canonical_json(&wire, &mut canonical).unwrap();
    let expected = format!("sha256:{}", guard_policy_snapshot::digest_bytes(&canonical));
    assert_eq!(reply["request_sha256"], json!(expected));

    let stopped = call(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
    assert_eq!(stopped["payload"]["drained"], json!(true));
}

/// A refused request is still bound to what was sent: the client has to be
/// able to read the code rather than discard the reply as unbound.
#[test]
fn a_refused_request_is_bound_to_what_was_sent() {
    let refused = call(
        Path::new(""),
        json!({"action": "submit_native_decision_receipt", "receipt": {}}),
    );
    assert_eq!(refused["status"], json!("error"));
    assert_eq!(refused["code"], json!("invalid_guard_home"));
    assert!(refused["request_sha256"]
        .as_str()
        .is_some_and(|digest| digest.starts_with("sha256:")));
}

/// The writer drains on its own thread, so a failure it meets there has to
/// ride back on the call a daemon always makes rather than wait for a counter
/// read the daemon may never make.
#[test]
fn a_submission_reply_carries_the_signals_a_counter_read_would() {
    let home = store_home("writer-op-signals", "record_basic");
    let queued = call(
        &home,
        json!({
            "action": "submit_command_activity",
            "harness": "claude-code",
            "event": "PostToolUse",
            "payload": {"tool_name": "Bash", "tool_input": {"command": "ls /tmp"}},
            "succeeded": true,
        }),
    );
    assert_eq!(queued["payload"]["queued"], json!(true));
    assert_eq!(queued["payload"]["policy_mutations"], json!(0));
    assert_eq!(queued["payload"]["store_fatal"], Value::Null);

    // A discovery the op refuses before it reaches the writer answers with the
    // same shape, so the client reads one reply shape for every submission.
    let refused = call(
        &home,
        json!({
            "action": "submit_composio_discovery",
            "harness": "claude-code",
            "payload": {},
            "succeeded": true,
        }),
    );
    assert_eq!(refused["payload"]["queued"], json!(false));
    assert_eq!(refused["payload"]["store_fatal"], Value::Null);

    let stopped = call(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
    assert_eq!(stopped["payload"]["drained"], json!(true));
}

/// Building the writer replays its journal. The daemon paid that at startup
/// when it owned the object; `start` is where it pays for it now, so the
/// first hook to record a decision does not wait for the replay.
#[test]
fn a_start_builds_the_writer_before_any_submission() {
    let home = store_home("writer-op-start", "record_basic");
    let started = call(&home, json!({"action": "start"}));
    assert_eq!(started["status"], json!("ok"));
    assert_eq!(started["payload"]["running"], json!(true));
    assert_eq!(started["payload"]["accepted"], json!(0));

    // The writer the start built is the writer a counter read finds, not a
    // second one: `stats` never starts one of its own.
    let stats = call(&home, json!({"action": "stats"}));
    assert_eq!(stats["payload"]["running"], json!(true));
    assert_eq!(stats["payload"]["started"], json!(true));

    let stopped = call(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
    assert_eq!(stopped["payload"]["drained"], json!(true));
}

/// A home no writer was ever built for is idle, not faulty. A reader that
/// treats a stopped writer as something to repair needs the two apart.
#[test]
fn a_home_without_a_writer_reports_that_none_was_started() {
    let home = temp_home("writer-op-unstarted");
    let stats = call(&home, json!({"action": "stats"}));
    assert_eq!(stats["payload"]["running"], json!(false));
    assert_eq!(stats["payload"]["started"], json!(false));
}

/// A writer whose thread has exited is replaced on the next submission. It
/// may still hold the mutations a caller has to wake its publishers for and
/// the store failure a caller has to recover from — the two things the signal
/// path exists to deliver. Dropping that writer silently would drop both, so
/// its replacement carries them.
#[test]
fn a_replaced_writer_hands_its_pending_signals_to_the_next_one() {
    let home = store_home("writer-op-carry", "record_basic");
    let started = call(&home, json!({"action": "start"}));
    assert_eq!(started["payload"]["running"], json!(true));

    {
        let slot = super::slot(&std::fs::canonicalize(&home).unwrap());
        let held = slot.writer.lock().unwrap();
        let resident = held.as_ref().expect("the start built a writer");
        resident
            .mutations
            .fetch_add(3, std::sync::atomic::Ordering::SeqCst);
        resident.fatal.record("native_guard_store_sqlite_corrupt");
        // Stopping the writer leaves it in the slot with its thread gone,
        // which is the state a writer that died on its own reaches.
        assert!(resident.writer.stop(10.0));
    }

    let queued = call(
        &home,
        json!({
            "action": "submit_command_activity",
            "harness": "claude-code",
            "event": "PostToolUse",
            "payload": {"tool_name": "Bash", "tool_input": {"command": "ls /tmp"}},
            "succeeded": true,
        }),
    );
    assert_eq!(queued["payload"]["queued"], json!(true));
    assert_eq!(queued["payload"]["policy_mutations"], json!(3));
    assert_eq!(
        queued["payload"]["store_fatal"]["code"],
        json!("native_guard_store_sqlite_corrupt")
    );

    // The mutation count is cleared by the read that reported it; the failure
    // waits for the acknowledgement that names it.
    let identifier = queued["payload"]["store_fatal"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let stats = call(
        &home,
        json!({"action": "stats", "store_fatal_ack": identifier}),
    );
    assert_eq!(stats["payload"]["policy_mutations"], json!(0));
    assert_eq!(stats["payload"]["store_fatal"], Value::Null);

    let stopped = call(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
    assert_eq!(stopped["payload"]["drained"], json!(true));
}

/// The writer saves on its own thread, so a store failure can arrive after
/// the drain page that gave it the last record. A later page with nothing to
/// record still reports it, until the client acknowledges it.
#[test]
fn a_drain_with_nothing_to_record_still_reports_the_store_failure() {
    use crate::hook_direct_evidence::{
        drain, DirectEvidenceQueue, HookDirectEvidenceDrainRequestV1,
    };

    let home = store_home("writer-op-drain-fatal", "record_basic");
    let queue = DirectEvidenceQueue::default();
    let request = HookDirectEvidenceDrainRequestV1 {
        guard_home: home.to_string_lossy().into_owned(),
        max_records: None,
        ack_through: None,
        ack_epoch: None,
    };
    let page = |source| -> Value {
        serde_json::from_slice(&drain(&request, &queue, source).unwrap()).unwrap()
    };
    // No writer runs, and the drain does not start one to look.
    assert!(page(Some("guard")).get("store_fatal").is_none());
    assert_eq!(
        call(&home, json!({"action": "stats"}))["payload"]["running"],
        json!(false)
    );

    let started = call(&home, json!({"action": "start"}));
    assert_eq!(started["payload"]["running"], json!(true));
    assert!(page(Some("guard")).get("store_fatal").is_none());
    {
        let slot = super::slot(&std::fs::canonicalize(&home).unwrap());
        let held = slot.writer.lock().unwrap();
        held.as_ref()
            .expect("the start built a writer")
            .fatal
            .record("native_guard_store_sqlite_corrupt");
    }
    let reported = page(Some("guard"))["store_fatal"].clone();
    assert_eq!(reported["code"], json!("native_guard_store_sqlite_corrupt"));
    // A recovery that failed is asked for again on the next page.
    assert_eq!(page(Some("guard"))["store_fatal"], reported);
    // A lane bound without a source leaves the failure to the client's own calls.
    assert!(page(None).get("store_fatal").is_none());

    let identifier = reported["id"].as_str().unwrap().to_owned();
    call(
        &home,
        json!({"action": "stats", "store_fatal_ack": identifier}),
    );
    assert!(page(Some("guard")).get("store_fatal").is_none());
    let stopped = call(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
    assert_eq!(stopped["payload"]["drained"], json!(true));
}
