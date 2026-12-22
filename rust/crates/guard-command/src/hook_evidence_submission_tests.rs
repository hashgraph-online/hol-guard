use super::*;
use crate::hook_evidence_writer::EvidenceSubmission;

#[test]
fn retained_activity_backpressure_is_not_a_drop_and_can_retry_once() {
    let gate = Gate::new();
    let journal = RecordingJournal::new();
    let store = StubStore::gated(queue_home(), Arc::clone(&gate));
    let writer = queue_writer(Arc::clone(&store), journal, 1);
    assert!(writer.submit_native_decision_receipt(&receipt("first")));
    gate.wait_for_entry();
    assert!(writer.submit_native_decision_receipt(&receipt("second")));
    let submit = || {
        writer.submit_command_activity_outcome(
            "claude-code",
            "PreToolUse",
            &command_payload(),
            true,
            Some("allow"),
            None,
            false,
            "not-applicable",
        )
    };
    assert_eq!(submit(), EvidenceSubmission::Retryable);
    assert_eq!(submit(), EvidenceSubmission::Retryable);
    assert_eq!(writer.stats().dropped, 0);
    // The legacy API still counts an unretained overflow as a drop.
    assert!(!writer.submit_command_activity(
        "claude-code",
        "PreToolUse",
        &command_payload(),
        true,
        Some("allow"),
        None,
        false,
        "not-applicable"
    ));
    assert_eq!(writer.stats().dropped, 1);
    gate.release();
    let deadline = Instant::now() + Duration::from_secs(DRAIN_BUDGET_SECONDS as u64);
    while !writer.settlement().settled {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(submit(), EvidenceSubmission::Accepted);
    assert!(writer.stop(DRAIN_BUDGET_SECONDS));
    assert_eq!(writer.stats().dropped, 1);
    assert_eq!(
        store
            .calls()
            .iter()
            .filter(|call| matches!(call, StoreCall::RecordCommandActivity { .. }))
            .count(),
        1
    );
}

#[test]
fn invalid_metadata_is_terminal_without_claiming_acceptance() {
    let (store, writer) = fixture(false);
    assert_eq!(
        writer.submit_command_activity_outcome(
            "claude-code",
            "PreToolUse",
            &command_payload(),
            true,
            Some("not-a-guard-action"),
            None,
            false,
            "not-applicable"
        ),
        EvidenceSubmission::Terminal
    );
    assert_eq!(
        writer.submit_command_activity_outcome(
            "claude-code",
            "PreToolUse",
            &command_payload(),
            true,
            Some("allow"),
            None,
            true,
            "accepted"
        ),
        EvidenceSubmission::Terminal
    );
    assert_eq!(writer.stats().accepted, 0);
    assert_eq!(writer.stats().dropped, 2);
    // Inapplicable discovery is neither accepted nor a dropped activity.
    assert_eq!(
        writer.submit_composio_discovery_outcome("claude-code", "Bash", &command_payload()),
        EvidenceSubmission::NotApplicable
    );
    assert_eq!(writer.stats().dropped, 2);
    assert!(writer.stop(DRAIN_BUDGET_SECONDS));
    assert!(store.calls().is_empty());
}

#[test]
fn stopping_is_retryable_but_individually_oversized_payload_is_terminal() {
    let (_, writer) = fixture(false);
    assert!(writer.stop(DRAIN_BUDGET_SECONDS));
    assert_eq!(
        writer.submit_command_activity_outcome(
            "claude-code",
            "PreToolUse",
            &command_payload(),
            true,
            Some("allow"),
            None,
            false,
            "not-applicable"
        ),
        EvidenceSubmission::Retryable
    );
    assert_eq!(writer.stats().dropped, 0);
    let writer = RuntimeHookEvidenceWriter::new(
        StubStore::new(queue_home(), false),
        deps_with_journal(RecordingJournal::new()),
        1,
        8,
        1,
        0.01,
        None,
    )
    .unwrap();
    assert_eq!(
        writer.submit_command_activity_outcome(
            "claude-code",
            "PreToolUse",
            &command_payload(),
            true,
            Some("allow"),
            None,
            false,
            "not-applicable"
        ),
        EvidenceSubmission::Terminal
    );
    assert_eq!(writer.stats().dropped, 1);
    assert_eq!(writer.stats().accepted, 0);
    assert!(writer.stop(DRAIN_BUDGET_SECONDS));
}
