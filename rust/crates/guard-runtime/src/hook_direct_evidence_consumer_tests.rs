use std::sync::Arc;

use super::super::commit_page;
use super::*;
use crate::policy_store::policy_store_direct_lane::tests::{
    binding, fixture, push, write_current_ack, Fixture,
};
use guard_policy_snapshot::POLICY_SNAPSHOT_PUSH_SCHEMA;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

pub(super) const FIRST: &str = "11111111111111111111111111111111";
pub(super) const SECOND: &str = "22222222222222222222222222222222";
pub(super) const GENERATION: u64 = 77;

#[test]
fn route_counter_observation_leaves_pending_evidence_untouched() {
    let fixture = managed_fixture("observe-direct-route-counters");
    let queue = fixture.store.direct_evidence();
    assert!(queue.offer(json!({"kind": "settled-evidence"})));
    queue
        .counters()
        .record(crate::hook_direct_counters::HarnessSlot::of("codex"), None);
    let observe = |home: &std::path::Path, shutdown| {
        let request = serde_json::from_value(json!({
            "guard_home": home,
            "batch": {"budget_ms": 100, "shutdown": shutdown, "observe_only": true},
        }))
        .unwrap();
        commit_page(&request, &fixture.store)
    };
    let reply: Value = serde_json::from_slice(&observe(&fixture.root, false).unwrap()).unwrap();
    assert_eq!(reply["counters"]["by_harness"]["codex"]["answer"], 1);
    assert_eq!(reply["record_count"], 0);
    assert_eq!(
        observe(&fixture.root, true).unwrap_err(),
        "direct_hook_evidence_observation_invalid"
    );
    assert!(observe(&fixture.root.join("other"), false).is_err());
    assert_eq!(queue.pending_len(), 1);
}

pub(super) fn managed_fixture(label: &str) -> Fixture {
    let mut fixture = fixture(label);
    fixture.store = PolicySnapshotStore::new_with_resident_generation(
        &fixture.root,
        &"a".repeat(64),
        GENERATION,
    )
    .unwrap();
    fixture
        .store
        .direct_evidence()
        .consumer
        .running
        .store(true, Ordering::Release);
    fixture
}

pub(super) fn bind(fixture: &Fixture, publication: &str) -> File {
    let lease = hold_lease(fixture, publication);
    push(fixture, Some(lane(fixture, publication, &lease))).unwrap();
    lease
}

fn hold_lease(fixture: &Fixture, publication: &str) -> File {
    let directory = fixture.root.join("direct-lane");
    fs::create_dir_all(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join(format!(".workspace-readiness-{publication}.live")))
        .unwrap();
    fs2::FileExt::lock_exclusive(&file).unwrap();
    file
}

fn lane(fixture: &Fixture, publication: &str, lease: &File) -> Value {
    let mut lane = binding(fixture, fixture.root.to_str().unwrap());
    let identity = lease.metadata().unwrap();
    lane["evidence_drain"] = json!(true);
    lane["evidence_consumer"] = json!(publication);
    lane["workspace_readiness_lease"] = json!({
        "publication": publication, "device": identity.dev(), "inode": identity.ino(),
    });
    lane
}

#[test]
fn managed_worker_consumes_without_a_poll_and_stops_with_its_lifetime() {
    let fixture = fixture("native-evidence-worker");
    let store = Arc::new(
        PolicySnapshotStore::new_with_resident_generation(
            &fixture.root,
            &"a".repeat(64),
            GENERATION,
        )
        .unwrap(),
    );
    let lease = hold_lease(&fixture, FIRST);
    store
        .push(&json!({
            "schema": POLICY_SNAPSHOT_PUSH_SCHEMA,
            "snapshot": fixture.snapshot,
            "direct_lane": lane(&fixture, FIRST, &lease),
        }))
        .unwrap();
    write_ack(&fixture, FIRST);
    let queue = store.direct_evidence();
    assert!(queue.offer(json!({"kind": "settled-evidence"})));
    let worker = start_native_consumer(&store).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while queue.pending_len() > 0 && Instant::now() < deadline {
        thread::sleep(RETRY);
    }
    assert_eq!(queue.pending_len(), 0);
    drop(worker);
    assert!(!queue.consumer.running.load(Ordering::Acquire));
    assert!(queue.offer(json!({"kind": "settled-evidence"})));
    assert!(!queue.consumer.tick(&store));
    assert_eq!(queue.pending_len(), 1);
}

pub(super) fn ack_path(fixture: &Fixture) -> std::path::PathBuf {
    fixture.root.join("direct-lane").join("ack.json")
}

pub(super) fn write_ack(fixture: &Fixture, publication: &str) {
    write_current_ack(fixture);
    let path = ack_path(fixture);
    let mut ack: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    ack["evidence_consumer"] = json!(publication);
    std::fs::write(path, serde_json::to_vec(&ack).unwrap()).unwrap();
}

fn request(
    fixture: &Fixture,
    generation: u64,
    publication: &str,
    shutdown: bool,
) -> Result<Value, String> {
    let request = serde_json::from_value(json!({
        "guard_home": fixture.store.guard_home(),
        "batch": {
            "budget_ms": 10,
            "shutdown": shutdown,
            "consumer": {"resident_generation": generation, "publication": publication}
        }
    }))
    .unwrap();
    commit_page(&request, &fixture.store).map(|bytes| serde_json::from_slice(&bytes).unwrap())
}

#[test]
fn shutdown_after_a_lost_reply_matches_only_a_submitted_consumer() {
    let fixture = managed_fixture("native-evidence-uncertain-publication");
    let request = |attempted: &str, previous: Option<&str>, generation: Option<u64>| {
        let request = serde_json::from_value(json!({
            "guard_home": fixture.store.guard_home(),
            "batch": {
                "budget_ms": 50,
                "shutdown": true,
                "consumer_candidates": {
                    "attempted": attempted,
                    "previous": previous,
                    "resident_generation": generation
                }
            }
        }))
        .unwrap();
        commit_page(&request, &fixture.store)
            .map(|bytes| serde_json::from_slice::<Value>(&bytes).unwrap())
    };
    assert_eq!(request(FIRST, None, None).unwrap_err(), STALE);
    assert_eq!(
        request(FIRST, None, Some(GENERATION + 1)).unwrap_err(),
        STALE
    );
    let legacy = request(FIRST, None, Some(GENERATION)).unwrap();
    assert_eq!(legacy["legacy_quiesced"], true);

    let mut legacy_lane = binding(&fixture, fixture.root.to_str().unwrap());
    legacy_lane["evidence_drain"] = json!(true);
    push(&fixture, Some(legacy_lane.clone())).unwrap();
    write_current_ack(&fixture);
    assert_eq!(
        request(FIRST, None, Some(GENERATION)).unwrap_err(),
        "direct_lane_ack_mismatch"
    );
    std::fs::remove_file(ack_path(&fixture)).unwrap();
    assert!(fixture.store.direct_lane_accepts_emergency_evidence());
    let producer = fixture.store.direct_evidence().track_producer();
    assert_eq!(
        request(FIRST, None, Some(GENERATION)).unwrap()["legacy_quiesced"],
        false
    );
    assert!(!fixture.store.direct_lane_accepts_emergency_evidence());
    drop(producer);
    assert_eq!(
        request(FIRST, None, Some(GENERATION)).unwrap()["legacy_quiesced"],
        true
    );

    let lease = bind(&fixture, SECOND);
    write_ack(&fixture, SECOND);
    let queue = fixture.store.direct_evidence();
    assert!(queue.offer(json!({"kind": "settled-evidence"})));
    assert_eq!(request(FIRST, None, None).unwrap_err(), STALE);
    assert_eq!(request(SECOND, None, None).unwrap_err(), STALE);
    assert_eq!(queue.pending_len(), 1);

    std::fs::remove_file(ack_path(&fixture)).unwrap();
    drop(lease);
    let drained = request(FIRST, Some(SECOND), None).unwrap();
    assert_eq!(drained["consumer"]["quiesced"], true);
    assert_eq!(queue.pending_len(), 0);
    assert_eq!(
        request(SECOND, None, None).unwrap()["consumer"]["quiesced"],
        true
    );

    push(&fixture, Some(legacy_lane)).unwrap();
    let legacy = request(SECOND, None, Some(GENERATION)).unwrap();
    assert_eq!(legacy["legacy_quiesced"], true);
    assert_eq!(legacy["record_count"], 0);
    assert_eq!(legacy["native_totals"]["records"], 1);
}

#[test]
fn an_observer_never_consumes_and_the_native_scheduler_reports_each_record_once() {
    let fixture = managed_fixture("native-evidence-observer");
    let _lease = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    let queue = fixture.store.direct_evidence();
    assert!(queue.offer(json!({"kind": "settled-evidence"})));
    let inflight = queue.consumer.try_exclusive().unwrap();
    let observed = request(&fixture, GENERATION, FIRST, false).unwrap();
    assert_eq!(observed["consumer"]["totals"]["records"], 0);
    assert_eq!(queue.pending_len(), 1);
    drop(inflight);
    assert!(queue.consumer.tick(&fixture.store));
    assert!(!queue.consumer.tick(&fixture.store));
    assert_eq!(queue.pending_len(), 0);
    for _ in 0..2 {
        let observed = request(&fixture, GENERATION, FIRST, false).unwrap();
        assert_eq!(observed["record_count"], 0);
        assert_eq!(observed["consumer"]["totals"]["records"], 1);
    }
    assert_eq!(
        request(&fixture, GENERATION + 1, FIRST, false).unwrap_err(),
        STALE
    );
}

#[test]
fn withdrawal_stops_scheduling_and_final_flush_waits_for_exclusive_ownership() {
    let fixture = managed_fixture("native-evidence-withdrawal");
    let lease = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    let queue = fixture.store.direct_evidence();
    assert!(queue.offer(json!({"kind": "settled-evidence"})));
    assert_eq!(
        request(&fixture, GENERATION, FIRST, true).unwrap_err(),
        STALE
    );

    let inflight = queue.consumer.try_exclusive().unwrap();
    std::fs::remove_file(ack_path(&fixture)).unwrap();
    assert_eq!(
        request(&fixture, GENERATION, FIRST, true).unwrap_err(),
        BUSY
    );
    assert_eq!(queue.pending_len(), 1);
    drop(inflight);
    assert_eq!(
        request(&fixture, GENERATION, FIRST, true).unwrap_err(),
        STALE
    );
    fs2::FileExt::unlock(&lease).unwrap();
    assert!(!queue.consumer.tick(&fixture.store));
    assert_eq!(queue.pending_len(), 1);

    let reservation = queue.reserve().unwrap();
    let pending = request(&fixture, GENERATION, FIRST, true).unwrap();
    assert_eq!(pending["consumer"]["quiesced"], false);
    assert_eq!(pending["consumer"]["totals"]["records"], 1);
    drop(reservation);
    let complete = request(&fixture, GENERATION, FIRST, true).unwrap();
    assert_eq!(complete["consumer"]["quiesced"], true);
    assert_eq!(complete["consumer"]["totals"]["records"], 1);
    assert!(queue.offer(json!({"kind": "settled-evidence"})));
    write_ack(&fixture, FIRST);
    fs2::FileExt::lock_exclusive(&lease).unwrap();
    assert!(!queue.consumer.tick(&fixture.store));
    assert_eq!(queue.pending_len(), 1);
}

#[test]
fn same_snapshot_replacement_drains_under_the_acked_owner_until_the_ack_moves() {
    let fixture = managed_fixture("native-evidence-replacement");
    let _first = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    let _second = bind(&fixture, SECOND);
    let queue = fixture.store.direct_evidence();
    // A same-policy push cannot unbind the consumer the live ACK names
    // (`policy_store_direct_lane_attested.rs`), so the first owner drains.
    assert!(queue.offer(json!({"kind": "settled-evidence"})));
    assert!(queue.consumer.tick(&fixture.store));
    assert_eq!(queue.pending_len(), 0);
    // Neither publication has withdrawn while the ACK stands.
    assert_eq!(
        request(&fixture, GENERATION, FIRST, true).unwrap_err(),
        STALE
    );
    assert_eq!(
        request(&fixture, GENERATION, SECOND, true).unwrap_err(),
        STALE
    );

    // Once the ACK moves, the new owner drains and is never retired.
    assert!(queue.offer(json!({"kind": "settled-evidence"})));
    write_ack(&fixture, SECOND);
    assert!(queue.consumer.tick(&fixture.store));
    assert_eq!(queue.pending_len(), 0);
}

#[test]
fn withdrawn_publisher_quiesces_while_a_peer_ack_owns_the_queue() {
    let fixture = managed_fixture("native-evidence-peer-ack");
    let first = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    let second = bind(&fixture, SECOND);
    let queue = fixture.store.direct_evidence();
    assert!(queue.offer(json!({"kind": "settled-evidence"})));
    // SECOND still holds its lease, so it may yet own pages.
    assert_eq!(
        request(&fixture, GENERATION, SECOND, true).unwrap_err(),
        STALE
    );

    // Withdrawal releases SECOND's lease but leaves FIRST's ACK in place.
    drop(second);
    let reply = request(&fixture, GENERATION, SECOND, true).unwrap();
    assert_eq!(reply["consumer"]["quiesced"], true);
    assert_eq!(reply["record_count"], 0);
    assert_eq!(queue.pending_len(), 1);
    assert_eq!(
        request(&fixture, GENERATION, SECOND, false).unwrap_err(),
        STALE
    );
    assert_eq!(
        request(&fixture, GENERATION + 1, SECOND, true).unwrap_err(),
        STALE
    );
    // The attested owner never hands off while its own ACK stands.
    assert_eq!(
        request(&fixture, GENERATION, FIRST, true).unwrap_err(),
        STALE
    );
    assert!(queue.consumer.tick(&fixture.store));
    assert_eq!(queue.pending_len(), 0);

    // With no live peer behind the ACK, nobody owns the queue, so the
    // withdrawn publication must not report itself quiesced.
    drop(first);
    assert_eq!(
        request(&fixture, GENERATION, SECOND, true).unwrap_err(),
        STALE
    );
}

#[test]
fn older_publication_quiesces_after_the_newer_publisher_withdraws_cleanly() {
    let fixture = managed_fixture("native-evidence-retired-peer");
    let older = bind(&fixture, SECOND);
    let newer = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    drop(older);
    // FIRST crashed: its ACK stays behind with no lease, so the older
    // publication may not claim the queue is settled on its behalf.
    drop(newer);
    let stale = |shutdown| request(&fixture, GENERATION, SECOND, shutdown).unwrap_err();
    assert_eq!(stale(true), STALE);

    // A clean withdrawal removes the ACK. No publisher is left to report the
    // writer's health, so the drain waits while the writer is busy.
    fs::remove_file(ack_path(&fixture)).unwrap();
    crate::hook_evidence_writer_op::while_slot_busy(fixture.store.guard_home(), || {
        let reply = request(&fixture, GENERATION, SECOND, true).unwrap();
        assert_eq!(reply["consumer"]["quiesced"], false);
    });
    // The queue is settled, so the drain has nothing left to wait for.
    let reply = request(&fixture, GENERATION, SECOND, true).unwrap();
    assert_eq!(reply["consumer"]["quiesced"], true);
    assert_eq!(reply["record_count"], 0);
    assert_eq!(stale(false), STALE);
    assert_eq!(
        request(&fixture, GENERATION + 1, SECOND, true).unwrap_err(),
        STALE
    );

    // Evidence that arrives late is drained by the withdrawn publication
    // itself, from the binding it withdrew with its lease.
    let queue = fixture.store.direct_evidence();
    assert!(queue.offer(json!({"kind": "late"})));
    let reply = request(&fixture, GENERATION, SECOND, true).unwrap();
    assert_eq!(reply["record_count"], 1, "{reply}");
    assert_eq!(queue.pending_len(), 0);
}

#[test]
fn relay_settles_its_queued_receipt_after_the_publication_is_withdrawn() {
    use crate::guard_store_tool_call_evidence_tests::{build_database, count, vectors};

    let fixture = managed_fixture("native-evidence-relay-barrier");
    let home = fixture.store.guard_home();
    let (receipts, inventory) = vectors();
    build_database(&home.join("guard.db"), &receipts, &inventory);
    let before = count(home, "runtime_receipts");
    let lease = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    let queue = fixture.store.direct_evidence();
    let queued = crate::mcp_relay_receipt::tests::record("block", "inline-denied", "review");
    assert!(queue.offer(queued));

    fs::remove_file(ack_path(&fixture)).unwrap();
    fs2::FileExt::unlock(&lease).unwrap();
    assert!(!queue.consumer.tick(&fixture.store));
    assert_eq!(queue.pending_len(), 1);
    assert_eq!(count(home, "runtime_receipts"), before);

    let relay_request = serde_json::from_value(json!({
        "guard_home": home,
        "batch": {"budget_ms": 250, "shutdown": false, "observation": {"cursor": null}},
    }))
    .unwrap();
    let bytes = commit_page(&relay_request, &fixture.store).unwrap();
    let response: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(response["record_count"], 1);
    assert_eq!(response["observation"]["delta"]["records"], 1);
    assert!(response["observation"]["quiesced"].is_null());
    assert_eq!(queue.pending_len(), 0);
    assert_eq!(count(home, "runtime_receipts"), before + 1);

    let flush = request(&fixture, GENERATION, FIRST, true).unwrap();
    assert_eq!(flush["consumer"]["quiesced"], true);
    assert_eq!(flush["record_count"], 0);
    assert_eq!(count(home, "runtime_receipts"), before + 1);
}

#[test]
fn an_expired_budget_cannot_take_an_idle_gate() {
    let consumer = NativeEvidenceConsumer::default();
    assert!(matches!(
        consumer.exclusive_until(Instant::now()),
        Err(error) if error == BUSY
    ));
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
    let fixture = managed_fixture("native-evidence-wait-for-producer");
    let lease = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    let queue = fixture.store.direct_evidence();
    let producer = queue.track_producer();
    fs::remove_file(ack_path(&fixture)).unwrap();
    fs2::FileExt::unlock(&lease).unwrap();
    let request = serde_json::from_value(json!({
        "guard_home": fixture.store.guard_home(),
        "batch": {
            "budget_ms": 2_000,
            "shutdown": true,
            "recover_store": true,
            "wait_for_quiescence": true,
            "consumer": {"resident_generation": GENERATION, "publication": FIRST}
        }
    }))
    .unwrap();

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
