use super::*;
use crate::hook_direct_evidence::{drain, HookDirectEvidenceDrainRequestV1};

fn page(queue: &DirectEvidenceQueue, ack: Option<&Value>) -> Value {
    let mut request = json!({"guard_home": "/home"});
    if let Some(previous) = ack {
        request["ack_through"] = previous["through"].clone();
        request["ack_epoch"] = previous["epoch"].clone();
    }
    let request: HookDirectEvidenceDrainRequestV1 = serde_json::from_value(request).unwrap();
    serde_json::from_slice(&drain(&request, queue, None).unwrap()).unwrap()
}

fn drained(queue: &DirectEvidenceQueue) -> Vec<Value> {
    page(queue, None)["records"].as_array().unwrap().clone()
}

/// Acknowledge every queued record, as the daemon's drain does.
fn acknowledge_all(queue: &DirectEvidenceQueue) {
    let mut previous = page(queue, None);
    while !previous["records"].as_array().unwrap().is_empty() {
        previous = page(queue, Some(&previous));
    }
}

fn commit_ticket(
    ticket: &str,
    pending: &PendingRelayEvidence,
    queue: &DirectEvidenceQueue,
) -> Value {
    commit_with(ticket, false, pending, queue)
}

fn commit_with(
    ticket: &str,
    filled: bool,
    pending: &PendingRelayEvidence,
    queue: &DirectEvidenceQueue,
) -> Value {
    let request = McpRelayCommitRequestV1 {
        guard_home: "/home".to_owned(),
        ticket: ticket.to_owned(),
        filled,
    };
    let result: Value = serde_json::from_slice(&commit(&request, pending, queue).unwrap()).unwrap();
    assert_eq!(result["schema"], json!(COMMIT_RESULT_SCHEMA));
    json!([result["committed"], result["retained"]])
}

const COMMITTED: [bool; 2] = [true, false];
const RETAINED: [bool; 2] = [false, true];
const UNKNOWN: [bool; 2] = [false, false];

#[test]
fn only_a_committed_forward_reaches_the_drain_and_only_once() {
    let pending = PendingRelayEvidence::default();
    let queue = DirectEvidenceQueue::default();
    let now = Instant::now();
    let committed = pending.hold(json!({"call": 1}), now).unwrap();
    let later = pending.hold(json!({"call": 2}), now).unwrap();
    assert_ne!(committed, later);
    assert!(drained(&queue).is_empty());

    assert_eq!(
        commit_ticket(&committed, &pending, &queue),
        json!(COMMITTED)
    );
    assert_eq!(commit_ticket(&committed, &pending, &queue), json!(UNKNOWN));
    assert_eq!(drained(&queue), vec![json!({"call": 1})]);
    assert_eq!(commit_ticket(&later, &pending, &queue), json!(COMMITTED));
}

#[test]
fn a_ticket_from_another_resident_releases_nothing() {
    let pending = PendingRelayEvidence::default();
    let other = PendingRelayEvidence::default();
    let queue = DirectEvidenceQueue::default();
    let ticket = other.hold(json!({"call": 1}), Instant::now()).unwrap();
    pending.hold(json!({"call": 2}), Instant::now()).unwrap();

    assert_eq!(commit_ticket(&ticket, &pending, &queue), json!(UNKNOWN));
    let no_sequence = format!("{}:", pending.epoch);
    for forged in ["", "1", ":1", "x:1", no_sequence.as_str()] {
        assert_eq!(
            commit_ticket(forged, &pending, &queue),
            json!(UNKNOWN),
            "{forged}"
        );
    }
    assert!(drained(&queue).is_empty());
}

#[test]
fn a_full_hold_refuses_until_uncommitted_tickets_expire() {
    let pending = PendingRelayEvidence::default();
    let queue = DirectEvidenceQueue::default();
    let start = Instant::now();
    let first = pending.hold(json!({"call": 0}), start).unwrap();
    for call in 1..MAX_HELD_RECORDS {
        assert!(pending.hold(json!({"call": call}), start).is_some());
    }
    assert!(pending.hold(json!({"call": "late"}), start).is_none());
    let later = start + HOLD_TTL;
    assert_eq!(
        pending.commit_into(&first, false, &queue, later),
        Commit::Unknown
    );
    let ticket = pending.hold(json!({"call": "fresh"}), later).unwrap();
    assert_eq!(
        pending.commit_into(&ticket, false, &queue, later),
        Commit::Committed
    );
    assert_eq!(drained(&queue), vec![json!({"call": "fresh"})]);
}

#[test]
fn a_full_drain_keeps_the_record_for_a_later_commit() {
    let pending = PendingRelayEvidence::default();
    let queue = DirectEvidenceQueue::default();
    let mut filler = 0_u64;
    while queue.offer(json!({"filler": filler})) {
        filler += 1;
    }
    let ticket = pending
        .hold(json!({"call": "ran"}), Instant::now())
        .unwrap();

    assert_eq!(commit_ticket(&ticket, &pending, &queue), json!(RETAINED));
    assert_eq!(commit_ticket(&ticket, &pending, &queue), json!(RETAINED));
    acknowledge_all(&queue);
    assert_eq!(commit_ticket(&ticket, &pending, &queue), json!(COMMITTED));
    assert_eq!(commit_ticket(&ticket, &pending, &queue), json!(UNKNOWN));
    assert_eq!(drained(&queue), vec![json!({"call": "ran"})]);
}

#[test]
fn an_oversized_record_is_not_held() {
    let pending = PendingRelayEvidence::default();
    let large = "x".repeat(MAX_RECORD_BYTES);
    assert!(pending
        .hold(json!({"blob": large}), Instant::now())
        .is_none());
}

#[test]
fn a_reserved_slot_is_kept_from_every_other_hold() {
    let pending = PendingRelayEvidence::default();
    let now = Instant::now();
    let slot = pending.reserve(now).expect("an empty hold reserves");
    let mut held = 0;
    while pending.hold(json!({"n": held}), now).is_some() {
        held += 1;
    }
    assert_eq!(held, MAX_HELD_RECORDS - 1);
    assert!(pending.reserve(now).is_none());
    assert!(slot.hold(json!({"observed": true}), now).is_some());
}

#[test]
fn an_unspent_slot_is_returned() {
    let pending = PendingRelayEvidence::default();
    let now = Instant::now();
    drop(pending.reserve(now).expect("an empty hold reserves"));
    let mut held = 0;
    while pending.hold(json!({"n": held}), now).is_some() {
        held += 1;
    }
    assert_eq!(held, MAX_HELD_RECORDS);
}

/// Saved grants are noted as used when the relay made the forward, and a commit repeated for a full
/// drain notes them once.
#[test]
fn a_held_use_leaves_with_its_first_commit() {
    let pending = PendingRelayEvidence::default();
    let ticket = pending.hold(json!({"call": 1}), Instant::now()).unwrap();
    let waiting = |pending: &PendingRelayEvidence| {
        let state = pending.state.lock().unwrap();
        state
            .records
            .iter()
            .filter(|held| held.used.is_some())
            .count()
    };
    pending.note_use("another:0", Use::new("/nonexistent-guard-home", "codex"));
    assert_eq!(waiting(&pending), 0);
    pending.note_use(&ticket, Use::new("/nonexistent-guard-home", "codex"));
    assert_eq!(waiting(&pending), 1);
    let queue = DirectEvidenceQueue::default();
    assert_eq!(commit_ticket(&ticket, &pending, &queue), json!(COMMITTED));
    assert_eq!(waiting(&pending), 0);
}

/// A saved password counts as made safe only once the relay says that Guard typed it.
#[test]
fn a_fill_counts_only_when_its_commit_says_guard_typed_it() {
    let home = std::path::PathBuf::from("/nonexistent-guard-home-fill");
    let call = crate::browser_live::call::Call::of(
        &home,
        "session".to_owned(),
        "codex",
        "relay",
        &json!({"mcp_tool_name": "browser_type"}),
        &serde_json::Map::new(),
        None,
    )
    .expect("a browser call");
    for filled in [false, true] {
        let pending = PendingRelayEvidence::default();
        let queue = DirectEvidenceQueue::default();
        let ticket = pending.hold(json!({"call": 1}), Instant::now()).unwrap();
        pending.note_fill(&ticket, call.clone());
        let (outcome, counted) = crate::browser_live::call::observe_next_enqueue_for_test(
            home.clone(),
            |_| {},
            || commit_with(&ticket, filled, &pending, &queue),
        );
        assert_eq!(outcome, json!(COMMITTED));
        assert_eq!(counted, filled);
    }
}
