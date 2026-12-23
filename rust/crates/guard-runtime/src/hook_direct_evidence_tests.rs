use super::{
    drain, DirectEvidenceQueue, HookDirectEvidenceDrainRequestV1, Paged, HEADROOM_RECORDS,
    MAX_QUEUED_RECORDS, MAX_RECORD_BYTES,
};
use serde_json::{json, Value};

fn peek_as_wire(
    queue: &DirectEvidenceQueue,
    ack: Option<u64>,
    epoch: Option<&str>,
    limit: usize,
) -> super::Peeked {
    let page = queue.acknowledge_and_peek(ack, epoch, limit);
    queue.note_page_issued(page.through).unwrap();
    page
}

fn request(
    max_records: Option<usize>,
    ack_through: Option<u64>,
    ack_epoch: Option<&str>,
) -> HookDirectEvidenceDrainRequestV1 {
    HookDirectEvidenceDrainRequestV1 {
        guard_home: "/home/guard/.hol-guard".to_owned(),
        max_records,
        ack_through,
        ack_epoch: ack_epoch.map(str::to_owned),
    }
}

fn drained_from(
    queue: &DirectEvidenceQueue,
    max_records: Option<usize>,
    ack_through: Option<u64>,
    ack_epoch: Option<&str>,
) -> Value {
    let request = request(max_records, ack_through, ack_epoch);
    serde_json::from_slice(&drain(&request, queue, None).unwrap()).unwrap()
}

/// A page from `queue`, acknowledging `ack_through` from the same queue.
fn drained(
    queue: &DirectEvidenceQueue,
    max_records: Option<usize>,
    ack_through: Option<u64>,
) -> Value {
    drained_from(queue, max_records, ack_through, Some(&queue.epoch))
}

#[test]
fn records_drain_once_in_order() {
    let queue = DirectEvidenceQueue::default();
    for index in 0..3 {
        assert!(queue.offer(json!({ "index": index })));
    }
    let page = drained(&queue, Some(2), None);
    assert_eq!(page["schema"], "guard-hook-direct-evidence.v1");
    assert_eq!(page["records"], json!([{ "index": 0 }, { "index": 1 }]));
    assert_eq!(page["remaining"], 1);
    let acknowledged = page["through"].as_u64();
    let page = drained(&queue, None, acknowledged);
    assert_eq!(page["records"], json!([{ "index": 2 }]));
    assert_eq!(page["remaining"], 0);
    assert_eq!(
        drained(&queue, None, page["through"].as_u64())["records"],
        json!([])
    );
}

#[test]
fn a_page_stays_queued_until_the_daemon_acknowledges_it() {
    let queue = DirectEvidenceQueue::default();
    assert!(queue.offer(json!({ "index": 0 })));
    let page = drained(&queue, None, None);
    assert_eq!(page["records"], json!([{ "index": 0 }]));
    assert_eq!(
        drained(&queue, None, None)["records"],
        json!([{ "index": 0 }])
    );
    let page = drained(&queue, None, page["through"].as_u64());
    assert_eq!(page["records"], json!([]));
    assert_eq!(page["remaining"], 0);
}

#[test]
fn a_full_queue_refuses_new_records() {
    let queue = DirectEvidenceQueue::default();
    for index in 0..MAX_QUEUED_RECORDS {
        assert!(queue.offer(json!(index)));
    }
    assert!(!queue.offer(json!("overflow")));
    let page = drained(&queue, Some(1), None);
    assert!(!queue.offer(json!("still full")));
    drained(&queue, Some(1), page["through"].as_u64());
    assert!(queue.offer(json!("fits again")));
}

#[test]
fn an_oversized_record_is_refused() {
    let queue = DirectEvidenceQueue::default();
    let large = "x".repeat(MAX_RECORD_BYTES);
    assert!(!queue.offer(json!({ "payload": large })));
    assert_eq!(drained(&queue, None, None)["remaining"], 0);
}

#[test]
fn a_page_stops_before_the_response_cap() {
    let queue = DirectEvidenceQueue::default();
    let large = "x".repeat(MAX_RECORD_BYTES - 64);
    assert!(queue.offer(json!({ "payload": large.clone() })));
    assert!(queue.offer(json!({ "payload": large })));
    let page = drained(&queue, None, None);
    assert_eq!(page["records"].as_array().unwrap().len(), 1);
    assert_eq!(page["remaining"], 1);
}

#[test]
fn a_cursor_from_another_resident_drops_nothing() {
    let earlier = DirectEvidenceQueue::default();
    for index in 0..3 {
        assert!(earlier.offer(json!({ "earlier": index })));
    }
    let stale = drained(&earlier, None, None);
    let restarted = DirectEvidenceQueue::default();
    assert_ne!(restarted.epoch, earlier.epoch);
    assert!(restarted.offer(json!({ "restarted": 0 })));
    let epoch = stale["epoch"].as_str();
    for _ in 0..2 {
        let page = drained_from(&restarted, None, stale["through"].as_u64(), epoch);
        assert_eq!(page["records"], json!([{ "restarted": 0 }]));
        assert_eq!(page["epoch"], json!(restarted.epoch));
    }
    let page = drained_from(&restarted, None, Some(1), None);
    assert_eq!(page["records"], json!([{ "restarted": 0 }]));
}

#[test]
fn headroom_keeps_a_worst_case_record_and_spare_slots_free() {
    let queue = DirectEvidenceQueue::default();
    assert!(queue.has_headroom());
    let large = "x".repeat(MAX_RECORD_BYTES - 64);
    for _ in 0..6 {
        assert!(queue.offer(json!({ "payload": large.clone() })));
    }
    assert!(queue.has_headroom());
    assert!(queue.offer(json!({ "payload": large })));
    assert!(!queue.has_headroom());
    // Headroom only gates the caller that asks; ordinary records still fit.
    assert!(queue.offer(json!({ "small": 0 })));

    let crowded = DirectEvidenceQueue::default();
    for index in 0..MAX_QUEUED_RECORDS - HEADROOM_RECORDS {
        assert!(crowded.offer(json!({ "index": index })));
    }
    assert!(crowded.has_headroom());
    assert!(crowded.offer(json!({ "index": "one more" })));
    assert!(!crowded.has_headroom());
}

#[test]
fn a_page_passes_over_plain_relay_records_and_the_ack_settles_them() {
    let plain = crate::mcp_relay_receipt::tests::record("forward", "policy", "allow");
    let queue = DirectEvidenceQueue::default();
    assert!(queue.offer(json!({ "index": 0 })));
    assert!(queue.offer(plain.clone()));
    assert!(queue.offer(json!({ "index": 2 })));
    assert!(queue.offer(plain.clone()));
    let peeked = peek_as_wire(&queue, None, Some(&queue.epoch), 3);
    assert_eq!(
        values(&peeked.records),
        [json!({ "index": 0 }), json!({ "index": 2 })]
    );
    assert_eq!(peeked.remaining, 0);
    assert!(peeked.settled.is_empty());
    let page = peek_as_wire(&queue, peeked.through, Some(&queue.epoch), 3);
    assert_eq!(page.settled, [plain.clone(), plain]);
    assert!(page.records.is_empty());
    assert_eq!(page.remaining, 0);
    assert_eq!(page.through, None);
}

#[test]
fn a_bound_drain_records_an_observed_tool_forward_without_exporting_evidence() {
    use crate::guard_store_cmd_vectors_tests::temp_home;
    use crate::guard_store_tool_call_evidence_tests::{build_database, count, vectors};
    use rusqlite::OptionalExtension;
    use std::time::{Duration, Instant};

    let home = temp_home("relay-observe-drain");
    let store = home.join("guard.db");
    let (receipts, inventory) = vectors();
    build_database(&store, &receipts, &inventory);
    let observe_item = json!({
        "source": "observe_mode",
        "observed_policy_action": "review",
        "authoritative_action": "allow",
    });
    let mut forward = crate::mcp_relay_receipt::tests::record("forward", "policy-observe", "allow");
    forward["decision"]["action"] = json!("review");
    forward["decision"]["policy_action"] = json!("review");
    forward["evidence_append"] = json!([observe_item]);
    let queue = DirectEvidenceQueue::default();
    assert!(queue.offer(forward));
    let mut request = request(None, None, Some(&queue.epoch));
    request.guard_home = home.to_str().unwrap().to_owned();
    let page = |request: &HookDirectEvidenceDrainRequestV1| -> Value {
        serde_json::from_slice(&drain(request, &queue, Some("oauth")).unwrap()).unwrap()
    };
    let first = page(&request);
    assert_eq!(first["records"], json!([]));
    request.ack_through = Some(first["through"].as_u64().unwrap());
    assert_eq!(page(&request)["records"], json!([]));

    let connection = rusqlite::Connection::open(&store).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let scanner_evidence: String = loop {
        let evidence = connection
            .query_row(
                "select scanner_evidence_json from runtime_receipts",
                [],
                |row| row.get(0),
            )
            .optional()
            .unwrap();
        if let Some(evidence) = evidence {
            break evidence;
        }
        assert!(
            Instant::now() < deadline,
            "the observed receipt was not recorded"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    let evidence: Value = serde_json::from_str(&scanner_evidence).unwrap();
    assert_eq!(evidence.as_array().unwrap().last(), Some(&observe_item));
    assert_eq!(count(&home, "runtime_receipts"), 1);
    drop(connection);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn plain_relay_records_never_leave_an_empty_page_with_more_queued() {
    let plain = crate::mcp_relay_receipt::tests::record("forward", "policy", "allow");
    let queue = DirectEvidenceQueue::default();
    for _ in 0..3 {
        assert!(queue.offer(plain.clone()));
    }
    for index in 0..3 {
        assert!(queue.offer(json!({ "index": index })));
    }
    let page = peek_as_wire(&queue, None, Some(&queue.epoch), 2);
    assert_eq!(
        values(&page.records),
        [json!({ "index": 0 }), json!({ "index": 1 })]
    );
    assert_eq!(page.remaining, 1);
    let page = peek_as_wire(&queue, page.through, Some(&queue.epoch), 2);
    assert_eq!(page.settled, [plain.clone(), plain.clone(), plain]);
    assert_eq!(values(&page.records), [json!({ "index": 2 })]);
    assert_eq!(page.remaining, 0);
}

#[test]
fn a_record_the_resident_cannot_write_is_still_paged() {
    let remembered = crate::mcp_relay_receipt::tests::record("remember", "policy", "allow");
    let queue = DirectEvidenceQueue::default();
    assert!(queue.offer(remembered.clone()));
    let page = drained(&queue, None, None);
    assert_eq!(page["records"], json!([remembered]));
}

#[test]
fn a_receipt_the_resident_could_not_write_is_paged_to_the_daemon() {
    let plain = crate::mcp_relay_receipt::tests::record("forward", "policy", "allow");
    let queue = DirectEvidenceQueue::default();
    assert!(queue.offer(plain.clone()));
    let page = peek_as_wire(&queue, None, Some(&queue.epoch), 3);
    assert!(page.records.is_empty());
    let page = peek_as_wire(&queue, page.through, Some(&queue.epoch), 3);
    assert_eq!(page.settled, std::slice::from_ref(&plain));
    queue.unwritten().requeue(page.settled);
    let page = peek_as_wire(&queue, page.through, Some(&queue.epoch), 3);
    assert_eq!(values(&page.records), [plain]);
    assert!(page.settled.is_empty());
}

#[test]
fn a_full_queue_still_takes_back_every_receipt_the_resident_could_not_write() {
    let plain = crate::mcp_relay_receipt::tests::record("forward", "policy", "allow");
    let queue = DirectEvidenceQueue::default();
    assert!(queue.offer(plain.clone()));
    assert!(queue.offer(plain.clone()));
    let page = peek_as_wire(&queue, None, Some(&queue.epoch), 3);
    let page = peek_as_wire(&queue, page.through, Some(&queue.epoch), 3);
    assert_eq!(page.settled.len(), 2);
    // Hooks fill the queue while the store write is in flight.
    for index in 0..MAX_QUEUED_RECORDS {
        assert!(queue.offer(json!({ "index": index })));
    }
    assert!(!queue.offer(json!({ "index": "over" })));
    queue.unwritten().requeue(page.settled);
    let mut handed_back = 0;
    let mut through = None;
    loop {
        let page = peek_as_wire(&queue, through, Some(&queue.epoch), 256);
        assert!(page.settled.is_empty());
        handed_back += page
            .records
            .iter()
            .filter(|paged| paged.record == plain)
            .count();
        if page.records.is_empty() {
            break;
        }
        through = page.through;
    }
    assert_eq!(handed_back, 2);
}

#[test]
fn a_drain_with_no_store_hands_the_receipt_back_to_the_daemon() {
    let plain = crate::mcp_relay_receipt::tests::record("forward", "policy", "allow");
    let queue = DirectEvidenceQueue::default();
    assert!(queue.offer(plain.clone()));
    let first = drained(&queue, None, None);
    assert_eq!(first["records"], json!([]));
    drained(&queue, None, first["through"].as_u64());
    // The writer thread finds no store under the request's home.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let page = peek_as_wire(&queue, None, Some(&queue.epoch), 3);
        if !page.records.is_empty() {
            assert_eq!(values(&page.records), [plain]);
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "receipt never handed back"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[test]
fn a_paged_receipt_says_whether_the_native_runtime_accepts_it() {
    let queue = DirectEvidenceQueue::default();
    assert!(queue.offer(json!({ "event": "PreToolUse", "receipt": { "decision_id": "d" } })));
    assert!(queue.offer(json!({ "event": "PreToolUse", "receipt": null })));
    assert!(queue.offer(json!({ "event": "PreToolUse" })));
    let records = drained(&queue, None, None)["records"].clone();
    assert_eq!(records[0]["receipt_valid"], json!(false));
    assert!(records[1].get("receipt_valid").is_none());
    assert!(records[2].get("receipt_valid").is_none());
}

#[test]
fn a_partly_recorded_record_is_charged_for_the_markers_it_keeps() {
    let queue = DirectEvidenceQueue::default();
    let record = json!({"receipt": {}});
    assert!(queue
        .try_offer_recorded(record, &["first_recorded", "second_recorded"], false, |_| 1)
        .is_ok());
    let kept = json!({"receipt": {}, "first_recorded": true});
    let state = queue.state.lock().unwrap();
    assert_eq!(state.records[0].record, kept);
    assert_eq!(state.bytes, serde_json::to_vec(&kept).unwrap().len());
}

fn values(records: &[Paged]) -> Vec<Value> {
    records.iter().map(|paged| paged.record.clone()).collect()
}

#[test]
fn only_a_hook_record_that_leaves_the_daemon_nothing_is_settled() {
    let settled = |record: &Value, capturing: bool| {
        let paged = Paged {
            seq: 1,
            record: record.clone(),
            activity: true,
            activity_progress: Default::default(),
        };
        super::record::settled(&paged, capturing)
    };
    let done = json!({
        "harness": "claude-code",
        "event": "PreToolUse",
        "receipt": {"event_name": "PreToolUse"},
        "receipt_valid": true,
        "receipt_recorded": true,
        "activity_recorded": true,
    });
    let edited = |edit: &dyn Fn(&mut serde_json::Map<String, Value>)| {
        let mut record = done.clone();
        edit(record.as_object_mut().unwrap());
        record
    };
    let notice = json!({"request_id": "req-1", "connector_name": "Example CLI"});
    let finished = [
        done.clone(),
        // A record from before the post-tool lane is a `PreToolUse`.
        edited(&|record| {
            record.remove("event");
        }),
        // A receipt the store refuses is never submitted.
        edited(&|record| {
            record.insert("receipt_valid".into(), json!(false));
            record.remove("receipt_recorded");
        }),
        edited(&|record| {
            record.insert("fence_wait_ms".into(), json!(300));
            record.insert("fence_wait_recorded".into(), json!(true));
        }),
        edited(&|record| {
            record.insert("fence_wait_ms".into(), json!(0));
        }),
        edited(&|record| {
            record.insert("connector_setup_notice".into(), notice.clone());
            record.insert("connector_notice_raised".into(), json!(true));
        }),
        // Only a `PreToolUse` raises a notice.
        edited(&|record| {
            record.insert("event".into(), json!("PostToolUse"));
            record.insert("connector_setup_notice".into(), notice.clone());
        }),
        // The daemon records no activity for a prompt.
        edited(&|record| {
            record.insert("event".into(), json!("UserPromptSubmit"));
            record.remove("activity_recorded");
        }),
    ];
    for record in &finished {
        assert!(settled(record, false), "{record}");
    }
    let receiptless = json!({
        "harness": "codex",
        "event": "PreToolUse",
        "receipt": null,
    });
    let receiptless_page = Paged {
        seq: 1,
        record: receiptless,
        activity: true,
        activity_progress: Default::default(),
    };
    assert!(!super::record::settled(&receiptless_page, false));
    let emergency = Paged {
        seq: 1,
        record: json!({
            "harness": "codex",
            "event": "PreToolUse",
            "receipt": null,
        }),
        activity: false,
        activity_progress: Default::default(),
    };
    assert!(super::record::settled(&emergency, false));
    let codex = edited(&|record| {
        record.insert("harness".into(), json!("codex"));
    });
    // Without the marker the daemon's capture records nothing either.
    assert!(settled(&codex, false));
    assert!(!settled(&codex, true));
    let captured = edited(&|record| {
        record.insert("harness".into(), json!("codex"));
        record.insert("capture_recorded".into(), json!(true));
    });
    assert!(settled(&captured, true));
    let left = [
        edited(&|record| {
            record.remove("receipt_recorded");
        }),
        edited(&|record| {
            record.remove("activity_recorded");
        }),
        edited(&|record| {
            record.insert("event".into(), json!("PostToolUse"));
            record.remove("activity_recorded");
        }),
        edited(&|record| {
            record.insert("fence_wait_ms".into(), json!(300));
        }),
        edited(&|record| {
            record.insert("connector_setup_notice".into(), notice.clone());
        }),
        edited(&|record| {
            record.insert("kind".into(), json!("mcp_tool_call"));
        }),
        edited(&|record| {
            record.insert("event".into(), Value::Null);
        }),
        edited(&|record| {
            record.insert("event".into(), json!("Stop"));
        }),
    ];
    for record in &left {
        assert!(!settled(record, false), "{record}");
    }
}
