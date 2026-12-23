use super::{drain, DirectEvidenceQueue, HookDirectEvidenceDrainRequestV1, MAX_QUEUED_RECORDS};
use serde_json::{json, Value};

fn queue() -> DirectEvidenceQueue {
    let queue = DirectEvidenceQueue::default();
    for i in 1..=3 {
        assert!(queue.offer(json!({"test_index": i})));
    }
    queue
}

fn wire(queue: &DirectEvidenceQueue, ack: Option<u64>, epoch: &str, max: usize) -> Value {
    let req = HookDirectEvidenceDrainRequestV1 {
        guard_home: "/nonexistent-direct-cursor-test-home".to_owned(),
        max_records: Some(max),
        ack_through: ack,
        ack_epoch: Some(epoch.to_owned()),
    };
    serde_json::from_slice(&drain(&req, queue, None).unwrap()).unwrap()
}

#[test]
fn unissued_high_and_future_cursors_cannot_drop_records() {
    let q = queue();
    let page = wire(&q, Some(u64::MAX), &q.epoch, 1);
    assert_eq!(page["through"], 1);
    assert_eq!(q.pending_len(), 3);
    assert!(q.offer(json!({"test_index": 4})));
    let page = wire(&q, Some(u64::MAX), &q.epoch, 1);
    assert_eq!(page["through"], 1);
    assert_eq!(q.pending_len(), 4);
    assert_eq!(wire(&q, Some(1), &q.epoch, 1)["through"], 2);
    assert_eq!(q.pending_len(), 3);
}

#[test]
fn guessed_intermediate_cursor_does_not_settle_an_unissued_page() {
    let q = queue();
    assert_eq!(wire(&q, None, &q.epoch, 1)["through"], 1);
    assert_eq!(wire(&q, Some(2), &q.epoch, 1)["through"], 1);
    assert_eq!(q.pending_len(), 3);
    assert_eq!(wire(&q, Some(1), &q.epoch, 1)["through"], 2);
    assert_eq!(q.pending_len(), 2);
    assert_eq!(wire(&q, Some(1), &q.epoch, 1)["through"], 2);
    assert_eq!(q.pending_len(), 2);
}

#[test]
fn lost_response_replays_and_cross_epoch_ack_is_ignored() {
    let q = queue();
    let page = wire(&q, None, &q.epoch, 2);
    let unrelated = queue();
    assert_ne!(q.epoch, unrelated.epoch);
    assert_eq!(wire(&q, Some(2), &unrelated.epoch, 2), page);
    assert_eq!(wire(&q, None, &q.epoch, 2), page);
    assert_eq!(wire(&q, Some(2), &q.epoch, 2)["sequences"], json!([3]));
    assert_eq!(q.pending_len(), 1);
}

#[test]
fn outstanding_pages_ack_in_either_order_and_old_retries_are_safe() {
    for later_first in [false, true] {
        let q = queue();
        assert_eq!(wire(&q, None, &q.epoch, 1)["through"], 1);
        assert_eq!(wire(&q, None, &q.epoch, 3)["through"], 3);
        // The records were paged but 2 was never a returned cursor.
        assert_eq!(wire(&q, Some(2), &q.epoch, 1)["through"], 1);
        assert_eq!(q.pending_len(), 3);
        if later_first {
            assert_eq!(wire(&q, Some(3), &q.epoch, 1)["through"], Value::Null);
            assert_eq!(wire(&q, Some(1), &q.epoch, 1)["through"], Value::Null);
        } else {
            assert_eq!(wire(&q, Some(1), &q.epoch, 1)["through"], 2);
            assert_eq!(wire(&q, Some(3), &q.epoch, 1)["through"], Value::Null);
        }
        assert!(q.offer(json!({"test_index": 4})));
        assert_eq!(wire(&q, Some(3), &q.epoch, 1)["through"], 4);
        assert_eq!(q.pending_len(), 1);
    }
}

#[test]
fn a_peek_not_encoded_for_return_cannot_be_acknowledged() {
    let q = queue();
    assert_eq!(q.acknowledge_and_peek(None, None, 1).through, Some(1));
    let page = q.acknowledge_and_peek(Some(1), Some(&q.epoch), 1);
    assert_eq!(page.through, Some(1));
    assert_eq!(q.pending_len(), 3);
    assert_eq!(wire(&q, None, &q.epoch, 1)["through"], 1);
    assert_eq!(wire(&q, Some(1), &q.epoch, 1)["through"], 2);
    assert_eq!(q.pending_len(), 2);
}

#[test]
fn tracker_bound_preserves_previously_issued_cursors() {
    let q = queue();
    {
        let mut state = q.state.lock().unwrap();
        for seq in 1..=MAX_QUEUED_RECORDS as u64 {
            state.note_issued(seq).unwrap();
        }
        assert!(state.note_issued(MAX_QUEUED_RECORDS as u64 + 1).is_err());
        assert!(state.note_issued(1).is_ok());
    }
    assert_eq!(wire(&q, Some(1), &q.epoch, 1)["through"], 2);
    assert_eq!(q.pending_len(), 2);
    let mut state = q.state.lock().unwrap();
    assert!(state.note_issued(MAX_QUEUED_RECORDS as u64 + 1).is_ok());
}

#[test]
fn native_commit_peek_and_exact_settlement_do_not_need_legacy_cursors() {
    let q = queue();
    let native = q.acknowledge_and_peek_for_commit(1);
    assert_eq!(native.records[0].seq, 1);
    q.state.lock().unwrap().forget(native.records[0].seq);
    assert_eq!(wire(&q, Some(2), &q.epoch, 1)["through"], 2);
    assert_eq!(q.pending_len(), 2);
    assert_eq!(wire(&q, Some(2), &q.epoch, 1)["through"], 3);
    assert_eq!(q.pending_len(), 1);
}

#[test]
fn independently_settled_native_pages_do_not_exhaust_legacy_cursor_capacity() {
    let q = DirectEvidenceQueue::default();
    for i in 1..=(MAX_QUEUED_RECORDS as u64 + 10) {
        assert!(q.offer(json!({"test_index": i})));
        assert_eq!(wire(&q, None, &q.epoch, 1)["through"], i);
        let native = q.acknowledge_and_peek_for_commit(1);
        assert_eq!(native.records[0].seq, i);
        q.state.lock().unwrap().forget(i);
        assert_eq!(q.pending_len(), 0);
    }
    assert!(q.offer(json!({"test_index": "still works"})));
    let page = wire(&q, None, &q.epoch, 1);
    assert_eq!(page["records"], json!([{"test_index":"still works"}]));
}

#[test]
fn native_settlement_reclaims_only_cursors_covering_no_pending_record() {
    let q = queue();
    assert_eq!(wire(&q, None, &q.epoch, 1)["through"], 1);
    assert_eq!(wire(&q, None, &q.epoch, 3)["through"], 3);
    // Both issued cursors can still settle record 1. Removing their later
    // records individually must not invalidate either acknowledgement.
    {
        let mut state = q.state.lock().unwrap();
        state.forget(2);
        state.forget(3);
    }
    assert_eq!(wire(&q, Some(2), &q.epoch, 1)["through"], 1);
    assert_eq!(q.pending_len(), 1);
    assert_eq!(wire(&q, Some(3), &q.epoch, 1)["through"], Value::Null);
    assert_eq!(q.pending_len(), 0);
}

#[test]
fn pages_encoded_after_native_settlement_do_not_consume_cursor_capacity() {
    let q = DirectEvidenceQueue::default();
    for i in 1..=(MAX_QUEUED_RECORDS as u64 + 10) {
        assert!(q.offer(json!({"test_index": i})));
        let pending = q.acknowledge_and_peek(None, None, 1);
        assert_eq!(pending.through, Some(i));
        q.state.lock().unwrap().forget(i);
        // The response can finish encoding after the record was settled.
        q.note_page_issued(pending.through).unwrap();
    }
    assert!(q.offer(json!({"test_index":"new"})));
    let page = wire(&q, Some(1), &q.epoch, 1);
    assert_eq!(page["records"], json!([{"test_index":"new"}]));
    assert_eq!(q.pending_len(), 1);
}

impl DirectEvidenceQueue {
    #[cfg(test)]
    pub(crate) fn try_offer_recorded(
        &self,
        record: Value,
        markers: &[&str],
        activity: bool,
        record_evidence: impl FnOnce(&Value) -> usize,
    ) -> Result<(), Value> {
        self.try_offer_recorded_with_progress(
            record,
            markers,
            activity,
            |record, _activity_allowed| {
                (
                    record_evidence(record),
                    super::DirectActivityProgress::default(),
                )
            },
        )
    }
}
