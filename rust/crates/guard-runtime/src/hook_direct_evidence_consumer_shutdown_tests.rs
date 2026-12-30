use super::*;

#[test]
fn an_expired_budget_cannot_take_an_idle_gate() {
    let consumer = NativeEvidenceConsumer::default();
    assert!(matches!(
        consumer.exclusive_until(Instant::now()),
        Err(error) if error == BUSY
    ));
}

#[test]
fn a_failed_shutdown_retry_preserves_committed_counts_and_acknowledgement() {
    for (error, is_commit_failure) in [
        (BUSY, false),
        (STALE, false),
        ("fixture commit failure", true),
    ] {
        let consumer = NativeEvidenceConsumer::default();
        let first = ConsumerReply {
            outcome: CommittedBatch {
                pages: 2,
                record_count: 3,
                ..CommittedBatch::default()
            },
            acknowledged: Some("recovery-ack".into()),
            quiesced: false,
            writer_health_busy: false,
        };
        let mut first = Some(first);
        let deadline = Instant::now() + Duration::from_secs(2);
        let reply = consumer
            .request_until_settled(true, deadline, || {
                first.take().ok_or_else(|| {
                    if is_commit_failure {
                        AttemptError::Commit(error.into())
                    } else {
                        AttemptError::Admission(error.into())
                    }
                })
            })
            .unwrap();
        assert_eq!(reply.outcome.pages, 2);
        assert_eq!(reply.outcome.record_count, 3);
        assert_eq!(reply.acknowledged.as_deref(), Some("recovery-ack"));
        assert_eq!(reply.outcome.failure.as_deref(), Some(error));
        assert!(!reply.quiesced);
        assert_eq!(
            consumer.status(reply.quiesced)["totals"]["failures"],
            usize::from(is_commit_failure)
        );
    }
}

#[test]
fn shutdown_preserves_fatal_until_writer_health_is_observed_again() {
    for writer_health_busy in [true, false] {
        let consumer = NativeEvidenceConsumer::default();
        let fatal = json!({"kind": "fixture-store-fatal"});
        let first = ConsumerReply {
            outcome: CommittedBatch {
                store_fatal: Some(fatal.clone()),
                failure: Some("fixture page failure".into()),
                ..CommittedBatch::default()
            },
            acknowledged: None,
            quiesced: false,
            writer_health_busy: false,
        };
        let next = ConsumerReply {
            outcome: CommittedBatch::default(),
            acknowledged: None,
            quiesced: !writer_health_busy,
            writer_health_busy,
        };
        let mut attempts = [first, next].into_iter();
        let reply = consumer
            .request_until_settled(true, Instant::now() + Duration::from_secs(2), || {
                Ok(attempts.next().unwrap_or_else(|| ConsumerReply {
                    outcome: CommittedBatch::default(),
                    acknowledged: None,
                    quiesced: false,
                    writer_health_busy,
                }))
            })
            .unwrap();
        assert_eq!(
            reply.outcome.store_fatal,
            writer_health_busy.then_some(fatal)
        );
        assert_eq!(
            reply.outcome.failure.as_deref(),
            Some("fixture page failure")
        );
        assert_eq!(reply.quiesced, !writer_health_busy);
    }
}

#[test]
fn an_initial_shutdown_rejection_does_not_count_as_a_commit_failure() {
    let consumer = NativeEvidenceConsumer::default();
    let deadline = Instant::now() + Duration::from_secs(2);
    let result = consumer.request_until_settled(true, deadline, || {
        Err(AttemptError::Admission(STALE.into()))
    });
    assert!(matches!(result, Err(error) if error == STALE));
    assert_eq!(consumer.status(false)["totals"]["failures"], 0);
}

#[test]
fn an_initial_shutdown_commit_failure_is_counted_once() {
    let fixture = managed_fixture("native-evidence-initial-commit-failure");
    let lease = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    let queue = fixture.store.direct_evidence();
    let record = crate::mcp_relay_receipt::tests::record("block", "policy-block", "block");
    assert!(crate::mcp_relay_receipt::is_plain(&record));
    assert!(!fixture
        .root
        .join(crate::local_store_read::STORE_FILE_NAME)
        .exists());
    assert!(queue.offer(record));
    fs::remove_file(ack_path(&fixture)).unwrap();
    fs2::FileExt::unlock(&lease).unwrap();

    let request = serde_json::from_value(json!({
        "guard_home": fixture.store.guard_home(),
        "batch": {
            "budget_ms": 2_000,
            "shutdown": true,
            "consumer": {"resident_generation": GENERATION, "publication": FIRST}
        }
    }))
    .unwrap();
    let error = commit_page(&request, &fixture.store).unwrap_err();
    assert_eq!(error, "mcp_relay_receipt_unwritten:1");
    assert_eq!(queue.consumer.status(false)["totals"]["failures"], 1);
    assert_eq!(queue.pending_len(), 1);
}

#[test]
fn final_flush_waits_for_a_busy_writer_health_slot() {
    let fixture = managed_fixture("native-evidence-writer-health");
    let lease = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    fs::remove_file(ack_path(&fixture)).unwrap();
    fs2::FileExt::unlock(&lease).unwrap();
    crate::hook_evidence_writer_op::while_slot_busy(fixture.store.guard_home(), || {
        let reply = request(&fixture, GENERATION, FIRST, true).unwrap();
        assert_eq!(reply["consumer"]["quiesced"], false);
    });
    let reply = request(&fixture, GENERATION, FIRST, true).unwrap();
    assert_eq!(reply["consumer"]["quiesced"], true);
}

#[test]
fn final_flush_waits_for_an_admitted_decision_that_has_not_offered_its_record() {
    let fixture = managed_fixture("native-evidence-admitted-producer");
    let lease = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    let queue = fixture.store.direct_evidence();
    let producer = queue.track_producer();
    assert!(fixture.store.direct_lane_accepts_emergency_evidence());

    fs::remove_file(ack_path(&fixture)).unwrap();
    fs2::FileExt::unlock(&lease).unwrap();
    assert!(!fixture.store.direct_lane_accepts_emergency_evidence());
    assert_eq!(queue.pending_len(), 0);
    let pending = request(&fixture, GENERATION, FIRST, true).unwrap();
    assert_eq!(pending["consumer"]["quiesced"], false);

    assert!(queue.offer(json!({"kind": "settled-evidence"})));
    drop(producer);
    let complete = request(&fixture, GENERATION, FIRST, true).unwrap();
    assert_eq!(complete["consumer"]["quiesced"], true);
    assert_eq!(complete["record_count"], 1);
}

#[test]
fn one_shutdown_request_waits_for_an_admitted_producer() {
    shutdown_waits_for_admitted_producer(
        "consumer",
        json!({"resident_generation": GENERATION, "publication": FIRST}),
    );
}

#[test]
fn candidate_shutdown_waits_for_the_previous_publication() {
    shutdown_waits_for_admitted_producer(
        "consumer_candidates",
        json!({"resident_generation": GENERATION, "attempted": SECOND, "previous": FIRST}),
    );
}

#[test]
fn candidate_shutdown_wait_requires_a_generation() {
    let fixture = managed_fixture("native-evidence-candidate-without-generation");
    let _lease = bind(&fixture, FIRST);
    let request = serde_json::from_value(json!({
        "guard_home": fixture.store.guard_home(),
        "batch": {
            "budget_ms": 2_000,
            "shutdown": true,
            "recover_store": true,
            "wait_for_quiescence": true,
            "consumer_candidates": {"attempted": FIRST}
        }
    }))
    .unwrap();
    assert_eq!(commit_page(&request, &fixture.store).unwrap_err(), STALE);
}

#[test]
fn unbound_shutdown_vetoes_a_live_producer_without_certifying_a_publication() {
    let fixture = managed_fixture("native-evidence-unbound-producer");
    let queue = fixture.store.direct_evidence();
    let request = serde_json::from_value(json!({
        "guard_home": fixture.store.guard_home(),
        "batch": {"budget_ms": 2_000, "shutdown": true, "observation": {"cursor": null}}
    }))
    .unwrap();
    let flush = || {
        let bytes = commit_page(&request, &fixture.store).unwrap();
        serde_json::from_slice::<Value>(&bytes).unwrap()
    };
    let producer = queue.track_producer();
    let pending = flush();
    assert_eq!(pending["record_count"], 0);
    assert_eq!(pending["legacy_quiesced"], false);
    assert_eq!(pending["observation"]["quiesced"], false);
    drop(producer);
    let complete = flush();
    assert!(complete.get("legacy_quiesced").is_none());
    assert_eq!(complete["observation"].get("quiesced"), Some(&Value::Null));
}

#[test]
fn candidate_shutdown_waits_for_an_admitted_legacy_producer() {
    let fixture = managed_fixture("native-evidence-wait-for-legacy-producer");
    let mut lane = binding(&fixture, fixture.root.to_str().unwrap());
    lane["evidence_drain"] = json!(true);
    push(&fixture, Some(lane)).unwrap();
    let queue = fixture.store.direct_evidence();
    let producer = queue.track_producer();
    assert!(queue.offer(json!({"kind": "settled-evidence", "sequence": 1})));
    let request = serde_json::from_value(json!({
        "guard_home": fixture.store.guard_home(),
        "batch": {
            "budget_ms": 2_000,
            "shutdown": true,
            "recover_store": true,
            "wait_for_quiescence": true,
            "consumer_candidates": {"resident_generation": GENERATION, "attempted": FIRST}
        }
    }))
    .unwrap();

    let reply = thread::scope(|scope| {
        let flush = scope.spawn(|| commit_page(&request, &fixture.store));
        let deadline = Instant::now() + Duration::from_secs(1);
        while queue.pending_len() != 0 {
            assert!(Instant::now() < deadline);
            thread::sleep(RETRY);
        }
        assert!(!fixture.store.direct_lane_accepts_emergency_evidence());
        assert!(queue.offer(json!({"kind": "settled-evidence", "sequence": 2})));
        drop(producer);
        flush.join().unwrap().unwrap()
    });
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(reply["legacy_quiesced"], true);
    assert!(reply.get("consumer").is_none());
    assert_eq!(reply["record_count"], 2);
    assert_eq!(queue.pending_len(), 0);
}

#[test]
fn candidate_shutdown_does_not_seal_a_replacement_legacy_binding() {
    let fixture = managed_fixture("native-evidence-legacy-replacement");
    let mut lane = binding(&fixture, fixture.root.to_str().unwrap());
    lane["evidence_drain"] = json!(true);
    push(&fixture, Some(lane.clone())).unwrap();
    let queue = fixture.store.direct_evidence();
    let producer = queue.track_producer();
    assert!(queue.offer(json!({"kind": "settled-evidence"})));
    let request = serde_json::from_value(json!({
        "guard_home": fixture.store.guard_home(),
        "batch": {
            "budget_ms": 2_000,
            "shutdown": true,
            "recover_store": true,
            "wait_for_quiescence": true,
            "consumer_candidates": {"resident_generation": GENERATION, "attempted": FIRST}
        }
    }))
    .unwrap();

    let reply = thread::scope(|scope| {
        let flush = scope.spawn(|| commit_page(&request, &fixture.store));
        let deadline = Instant::now() + Duration::from_secs(1);
        while queue.pending_len() != 0 {
            assert!(Instant::now() < deadline);
            thread::sleep(RETRY);
        }
        assert!(!fixture.store.direct_lane_accepts_emergency_evidence());
        push(&fixture, Some(lane)).unwrap();
        drop(producer);
        flush.join().unwrap().unwrap()
    });
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(reply["legacy_quiesced"], false);
    assert_eq!(reply["failure"], "direct_lane_ack_mismatch");
    assert_eq!(reply["record_count"], 1);
    assert!(fixture.store.direct_lane_accepts_emergency_evidence());
}

fn shutdown_waits_for_admitted_producer(publication_key: &str, publication: Value) {
    let fixture = managed_fixture("native-evidence-wait-for-producer");
    let lease = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    let queue = fixture.store.direct_evidence();
    let producer = queue.track_producer();
    fs::remove_file(ack_path(&fixture)).unwrap();
    fs2::FileExt::unlock(&lease).unwrap();
    let mut request = json!({
        "guard_home": fixture.store.guard_home(),
        "batch": {
            "budget_ms": 2_000,
            "shutdown": true,
            "recover_store": true,
            "wait_for_quiescence": true
        }
    });
    request["batch"][publication_key] = publication;
    let request = serde_json::from_value(request).unwrap();

    let reply = thread::scope(|scope| {
        let flush = scope.spawn(|| commit_page(&request, &fixture.store));
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if queue
                .consumer
                .try_exclusive()
                .is_ok_and(|state| state.retired.as_deref() == Some(FIRST))
            {
                break;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(RETRY);
        }
        assert!(queue.offer(json!({"kind": "settled-evidence"})));
        drop(producer);
        flush.join().unwrap().unwrap()
    });
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(reply["consumer"]["quiesced"], true);
    assert_eq!(reply["record_count"], 1);
    assert_eq!(queue.pending_len(), 0);
}

/// A one-shot publisher binds the same policy for its own consumer, so the
/// daemon's binding is displaced. `restore_first` reads the lane once before
/// the daemon withdraws, which swaps the daemon's binding back in.
fn displaced_daemon_withdraws(label: &str, restore_first: bool) -> (Fixture, File) {
    let fixture = managed_fixture(label);
    let daemon = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    let one_shot = bind(&fixture, SECOND);
    if restore_first {
        assert_eq!(
            fixture.store.evidence_consumer_publication().as_deref(),
            Some(FIRST)
        );
    }
    fs::remove_file(ack_path(&fixture)).unwrap();
    fs2::FileExt::unlock(&daemon).unwrap();
    (fixture, one_shot)
}

#[test]
fn a_displaced_publisher_drains_at_shutdown_after_it_withdraws() {
    for restore_first in [false, true] {
        let (fixture, _one_shot) =
            displaced_daemon_withdraws("native-evidence-displaced-drain", restore_first);
        assert_eq!(
            fixture.store.evidence_consumer_publication().as_deref(),
            Some(SECOND),
            "restore_first={restore_first}"
        );
        let queue = fixture.store.direct_evidence();
        assert!(queue.offer(json!({"kind": "settled-evidence"})));
        assert_eq!(
            request(&fixture, GENERATION, FIRST, false).unwrap_err(),
            STALE,
            "only the shutdown flush may name a withdrawn consumer"
        );
        assert_eq!(queue.pending_len(), 1, "restore_first={restore_first}");
        let flush = request(&fixture, GENERATION, FIRST, true).unwrap();
        assert_eq!(
            flush["consumer"]["quiesced"], true,
            "restore_first={restore_first}: {flush}"
        );
        assert_eq!(
            flush["record_count"], 1,
            "restore_first={restore_first}: {flush}"
        );
        assert_eq!(queue.pending_len(), 0, "restore_first={restore_first}");
        assert_eq!(
            request(
                &fixture,
                GENERATION,
                "44444444444444444444444444444444",
                true
            )
            .unwrap_err(),
            STALE
        );
    }
}

#[path = "hook_direct_evidence_consumer_relay_tests.rs"]
mod relay;
