use super::*;

#[test]
fn issued_legacy_page_replays_and_retires_across_native_publication() {
    let fixture = managed_fixture("legacy-issued-handoff");
    let queue = fixture.store.direct_evidence();
    let drain = |ack: Option<u64>, epoch: Option<&str>, max_records: usize| {
        let request = serde_json::from_value(json!({
            "guard_home": fixture.root,
            "ack_through": ack,
            "ack_epoch": epoch,
            "max_records": max_records,
        }))
        .unwrap();
        super::super::super::drain_managed(&request, &fixture.store)
            .map(|bytes| serde_json::from_slice::<Value>(&bytes).unwrap())
    };
    let mut legacy = binding(&fixture, fixture.root.to_str().unwrap());
    legacy["evidence_drain"] = json!(true);
    push(&fixture, Some(legacy)).unwrap();
    write_current_ack(&fixture);

    let pre = |id: &str| {
        json!({
            "harness": "claude-code",
            "event": "PreToolUse",
            "payload": {
                "tool_name": "Bash", "tool_input": {"command": "pwd"},
                "tool_use_id": id,
            },
            "harness_response": {"policy_action": "allow"},
            "workspace": fixture.root,
            "home_dir": fixture.root,
        })
    };
    let first = pre("legacy-first");
    let second = pre("legacy-second");
    assert!(queue.offer_answer(first.clone(), false));
    assert!(queue.offer_answer(second.clone(), false));
    let issued = drain(None, None, 2).unwrap();
    let epoch = issued["epoch"].as_str().unwrap();
    assert_eq!(issued["records"], json!([first, second]));
    assert_eq!(issued["through"], 2);

    let _lease = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    assert_eq!(
        fixture.store.evidence_consumer_publication().as_deref(),
        Some(FIRST)
    );
    assert!(queue.offer(json!({"kind": "new-native-evidence"})));
    // An active publication may consume a safe later record, never an
    // exposed legacy predecessor. An invented or wrong-epoch ACK cannot
    // retire either older raw record or obtain the later record.
    let _ = queue.consumer.tick(&fixture.store);
    assert!(queue.pending_len() >= 2);
    for (ack, ack_epoch) in [
        (None, None),
        (Some(3), Some(epoch)),
        (Some(2), Some("wrong-epoch")),
    ] {
        let replay = drain(ack, ack_epoch, 2).unwrap();
        assert_eq!(replay["records"], issued["records"]);
        assert_eq!(replay["sequences"], issued["sequences"]);
        assert_eq!(replay["through"], 2);
    }
    assert_eq!(
        drain(None, None, 1).unwrap_err(),
        "direct_hook_evidence_unhandled"
    );

    // Acknowledging an actual issued cursor succeeds without handing new
    // native publication work to the legacy reader. A lost ACK reply is safe
    // to retry, but arbitrary / stale cursor values grant no new access.
    let retired = drain(Some(2), Some(epoch), 2).unwrap();
    assert_eq!(retired["records"], json!([]));
    assert!(retired["through"].is_null());
    let retried = drain(Some(2), Some(epoch), 2).unwrap();
    assert_eq!(retried["records"], json!([]));
    assert!(retried["through"].is_null());
    for (ack, ack_epoch) in [
        (None, None),
        (Some(3), Some(epoch)),
        (Some(2), Some("wrong-epoch")),
    ] {
        assert_eq!(
            drain(ack, ack_epoch, 2).unwrap_err(),
            "direct_hook_evidence_native_consumer"
        );
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while queue.pending_len() > 0 && Instant::now() < deadline {
        queue.consumer.tick(&fixture.store);
        thread::sleep(RETRY);
    }
    assert_eq!(queue.pending_len(), 0);
}

#[test]
fn active_native_publication_waits_for_the_old_writer_and_issued_ack() {
    use crate::hook_evidence_writer_op::{
        evaluate_hook_evidence_writer_request, HookEvidenceWriterRequestV1,
        HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA,
    };
    let fixture = managed_fixture("legacy-issued-writer-handoff");
    let queue = fixture.store.direct_evidence();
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
    crate::guard_store_cmd_vectors_tests::build_database(
        &fixture.root.join("guard.db"),
        &vectors,
        scenario,
    );
    let write = |action: Value| {
        let mut wire = json!({
            "schema": HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA,
            "request_id": "legacy-issued-writer",
            "guard_home": fixture.root,
            "source": "guard",
        });
        wire.as_object_mut()
            .unwrap()
            .extend(action.as_object().unwrap().clone());
        let request: HookEvidenceWriterRequestV1 = serde_json::from_value(wire).unwrap();
        serde_json::from_slice::<Value>(&evaluate_hook_evidence_writer_request(&request).unwrap())
            .unwrap()
    };
    let drain = |ack: Option<u64>, epoch: Option<&str>| {
        let request = serde_json::from_value(json!({
            "guard_home": fixture.root, "ack_through": ack, "ack_epoch": epoch,
        }))
        .unwrap();
        super::super::super::drain_managed(&request, &fixture.store)
            .map(|bytes| serde_json::from_slice::<Value>(&bytes).unwrap())
    };
    let mut legacy = binding(&fixture, fixture.root.to_str().unwrap());
    legacy["evidence_drain"] = json!(true);
    push(&fixture, Some(legacy)).unwrap();
    write_current_ack(&fixture);
    let payload = json!({
        "tool_name": "Bash", "tool_input": {"command": "pwd"},
        "tool_use_id": "toolu_01R4q8Yt2mZ6nP3x",
    });
    let pre = json!({
        "harness": "claude-code", "event": "PreToolUse", "payload": payload,
        "harness_response": {"policy_action": "allow"},
        "workspace": fixture.root, "home_dir": fixture.root,
    });
    assert!(queue.offer_answer(pre.clone(), false));
    let issued = drain(None, None).unwrap();
    let epoch = issued["epoch"].as_str().unwrap();
    assert_eq!(issued["records"], json!([pre]));
    assert_eq!(issued["through"], 1);

    let lease = hold_lease(&fixture, FIRST);
    let mut native = lane(&fixture, FIRST, &lease);
    native["review_oauth_source"] = json!("guard");
    push(&fixture, Some(native)).unwrap();
    write_ack(&fixture, FIRST);
    assert_eq!(
        fixture.store.direct_lane_writer_source().as_deref(),
        Some("guard")
    );
    let mut post_payload = payload.clone();
    post_payload["exit_code"] = json!(0);
    assert!(queue.offer_answer(
        json!({
            "harness": "claude-code", "event": "PostToolUse", "payload": post_payload,
        }),
        true
    ));
    // The old reader may replay its original page; the actual managed
    // resident must not preempt that writer or settle its later post.
    let _ = queue.consumer.tick(&fixture.store);
    assert_eq!(queue.pending_len(), 2);
    let replay = drain(None, None).unwrap();
    assert_eq!(replay["records"], issued["records"]);
    assert_eq!(replay["through"], 1);
    let written = write(json!({
        "action": "submit_command_activity", "harness":"claude-code",
        "event":"PreToolUse", "payload":replay["records"][0]["payload"],
        "policy_action":"allow", "succeeded":true,
    }));
    assert_eq!(written["payload"]["queued"], true);
    let _ = queue.consumer.tick(&fixture.store);
    assert_eq!(queue.pending_len(), 2);
    let retired = drain(Some(1), Some(epoch)).unwrap();
    assert_eq!(retired["records"], json!([]));
    assert!(retired["through"].is_null());
    let deadline = Instant::now() + Duration::from_secs(3);
    while queue.pending_len() > 0 && Instant::now() < deadline {
        queue.consumer.tick(&fixture.store);
        thread::sleep(RETRY);
    }
    assert_eq!(queue.pending_len(), 0);
    let stats = write(json!({"action": "stats"}));
    assert_eq!(stats["payload"]["accepted"], 2);
    assert_eq!(
        write(json!({"action":"stop", "timeout_seconds":10.0}))["payload"]["drained"],
        true
    );
    let db = rusqlite::Connection::open(fixture.root.join("guard.db")).unwrap();
    let rows: Vec<String> = db
        .prepare("select execution_status from command_activity where policy_action = 'allow'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(rows, ["confirmed_success"]);
    let total: i64 = db
        .query_row("select count(*) from command_activity", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(total, 1, "duplicate or unpaired execution");
}
