//! Queue page settlement tests.

use super::*;

#[test]
fn a_queued_record_handed_back_without_its_flag_loses_the_flag_in_the_queue() {
    let queue = DirectEvidenceQueue::default();
    let mut queued = crate::mcp_relay_receipt::tests::record("forward", "inline-approved", "allow");
    queued["remember"] = json!(true);
    queue.unwritten().requeue(vec![queued.clone()]);
    let mut forward = queued.clone();
    forward.as_object_mut().unwrap().remove("remember");
    let mut paged = queue
        .acknowledge_and_peek(None, None, DEFAULT_DRAIN_RECORDS)
        .records;
    let sequence = paged[0].seq;
    keep_handed_back(&queue, &mut paged, &[(sequence, forward.clone())]);
    assert_eq!(paged.len(), 1);
    assert_eq!(paged[0].record, forward);
    let again = queue
        .acknowledge_and_peek(None, None, DEFAULT_DRAIN_RECORDS)
        .records;
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].record, forward);

    let mut written = again;
    keep_handed_back(&queue, &mut written, &[]);
    assert!(written.is_empty());
    // The finished record left the queue, so no later page writes it.
    let after = queue
        .acknowledge_and_peek(None, None, DEFAULT_DRAIN_RECORDS)
        .records;
    assert!(after.is_empty());
}

/// One page holds two remembered records: the first is written in full,
/// the second comes back stripped. The page fails on the second, and the
/// retry sees only the second, without its flag.
#[test]
fn a_failed_page_retries_only_what_the_writer_handed_back() {
    let queue = DirectEvidenceQueue::default();
    let remembered = |tool: &str| {
        let mut record =
            crate::mcp_relay_receipt::tests::record("forward", "inline-approved", "allow");
        record["tool_name"] = json!(tool);
        record["params"]["name"] = json!(tool);
        record["remember"] = json!(true);
        record
    };
    let (first, second) = (remembered("first"), remembered("second"));
    queue
        .unwritten()
        .requeue(vec![first.clone(), second.clone()]);
    let mut stripped = second.clone();
    stripped.as_object_mut().unwrap().remove("remember");
    let mut paged = queue
        .acknowledge_and_peek(None, None, DEFAULT_DRAIN_RECORDS)
        .records;
    let sequence = paged[1].seq;
    keep_handed_back(&queue, &mut paged, &[(sequence, stripped.clone())]);
    assert_eq!(paged.len(), 1);
    assert!(has_unfinished_records(&paged, ""));
    let retried = queue
        .acknowledge_and_peek(None, None, DEFAULT_DRAIN_RECORDS)
        .records;
    assert_eq!(retried.len(), 1);
    assert_eq!(retried[0].record, stripped);
}

#[test]
fn a_batch_acknowledges_the_queue_across_page_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().to_str().unwrap();
    let queue = DirectEvidenceQueue::default();
    for sequence in 0..=DEFAULT_DRAIN_RECORDS {
        assert!(queue.offer(json!({ "test_sequence": sequence })));
    }
    let bytes = commit_batch(false, Instant::now() + Duration::from_secs(2), || {
        commit_queued(home, &queue, None)
    })
    .and_then(|outcome| outcome.into_wire(&queue, None))
    .unwrap();
    let batch: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(batch["pages"], 2);
    assert_eq!(batch["record_count"], DEFAULT_DRAIN_RECORDS + 1);
    assert_eq!(batch["more"], false);
    assert_eq!(commit_queued(home, &queue, None).unwrap().record_count, 0);
}

/// A page the store took only part of still settles the queue: the
/// written record leaves it before the partial write is reported, so the
/// retry of the handed-back record cannot write the finished receipt a
/// second time.
#[test]
fn a_partially_written_page_settles_the_queue_before_reporting_the_failure() {
    let queue = DirectEvidenceQueue::default();
    let relayed = |tool: &str| {
        let mut record = crate::mcp_relay_receipt::tests::record("block", "policy-block", "block");
        record["tool_name"] = json!(tool);
        record["params"]["name"] = json!(tool);
        record
    };
    assert!(queue.offer(relayed("written")));
    assert!(queue.offer(relayed("handed_back")));
    let mut paged = queue
        .acknowledge_and_peek_for_commit(DEFAULT_DRAIN_RECORDS)
        .records;
    assert_eq!(paged.len(), 2);
    let unwritten = vec![(paged[1].seq, paged[1].record.clone())];

    let error = write_plain(&queue, "", &mut paged, move |_, _| unwritten).unwrap_err();

    assert_eq!(error, "mcp_relay_receipt_unwritten:1");
    assert_eq!(paged.len(), 1);
    assert_eq!(paged[0].record["tool_name"], json!("handed_back"));
    assert_eq!(queue.pending_len(), 1);
    let retried = queue
        .acknowledge_and_peek_for_commit(DEFAULT_DRAIN_RECORDS)
        .records;
    assert_eq!(retried.len(), 1);
    assert_eq!(retried[0].record["tool_name"], json!("handed_back"));
}

/// A relayed record the resident composes no receipt from stays out of
/// the native commit page. The page used to carry it and fail on it, and
/// nothing took it off the queue, so every later commit failed the same
/// way and the evidence behind it never drained.
#[test]
fn a_relay_record_without_a_receipt_keeps_the_native_commit_page_open() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().to_str().unwrap();
    let queue = DirectEvidenceQueue::default();
    let mut unwritable = crate::mcp_relay_receipt::tests::record("block", "policy-block", "block");
    // A block whose action names no block event: no receipt composes from
    // it now and none would compose from it later either.
    unwritable["policy_action"] = json!("allow");
    assert!(!mcp_relay_receipt::is_plain(&unwritable));
    assert!(queue.offer(unwritable));

    let page = commit_queued(home, &queue, None).unwrap();

    assert_eq!(page.record_count, 0);
    assert_eq!(page.remaining, 0);
    assert!(page.store_fatal.is_none());
    // The record keeps its place for the daemon's own writer instead of
    // blocking the resident's page.
    assert_eq!(queue.pending_len(), 1);
}

#[test]
fn an_ordinary_record_behind_an_uncomposed_relay_record_still_commits() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().to_str().unwrap();
    let queue = DirectEvidenceQueue::default();
    let mut unwritable = crate::mcp_relay_receipt::tests::record("block", "policy-block", "block");
    unwritable["policy_action"] = json!("allow");
    assert!(queue.offer(unwritable));
    assert!(queue.offer(json!({"ordinary": true})));

    let page = commit_queued(home, &queue, None).unwrap();

    assert_eq!(page.record_count, 1);
    assert_eq!(queue.pending_len(), 1);
}

#[test]
fn a_blocked_legacy_activity_can_report_store_fatal_without_issuing_a_cursor() {
    let queue = DirectEvidenceQueue::default();
    assert!(queue.offer_answer(json!({"event":"PreToolUse"}), true));
    assert!(queue.offer_answer(json!({"event":"PostToolUse"}), true));
    let fatal = json!({"id":"fixture-fatal", "code":"native_guard_store_sqlite_corrupt"});
    let health: Value =
        serde_json::from_slice(&blocked_legacy_page(&queue, Some(fatal.clone())).unwrap()).unwrap();
    assert_eq!(health["epoch"], queue.epoch);
    assert_eq!(health["store_fatal"], fatal);
    assert_eq!(health["records"], json!([]));
    assert_eq!(health["sequences"], json!([]));
    assert_eq!(health["remaining"], 2);
    assert!(health["through"].is_null());
    // No cursor was issued, and a client may not guess a sequence through
    // the pending pre/post pair merely because it saw this health signal.
    assert_eq!(
        queue
            .acknowledge_and_peek(Some(2), Some(&queue.epoch), 2)
            .records
            .len(),
        2
    );
    assert_eq!(queue.pending_len(), 2);
    assert_eq!(blocked_legacy_page(&queue, None).unwrap_err(), UNHANDLED);
    assert_eq!(
        blocked_legacy_page(&queue, Some(Value::Null)).unwrap_err(),
        UNHANDLED
    );
}
