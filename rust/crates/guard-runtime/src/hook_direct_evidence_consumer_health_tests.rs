use std::fs;

use rusqlite::Connection;
use serde_json::{json, Value};

use super::super::super::commit_page;
use super::super::tests::{ack_path, bind, managed_fixture, write_ack, FIRST, GENERATION, SECOND};
use super::*;
use crate::hook_evidence_store_gate::hold_storage_gate;
use crate::hook_evidence_writer_op::{seed_drained_fatal, start_test_run_watcher};
use crate::sqlite_store_probe::evidence_store_key;

#[test]
fn live_health_check_only_acknowledges_the_exact_failure_on_a_healthy_store() {
    let fixture = managed_fixture("evidence-store-health-ack");
    let _lease = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    let home = fixture.store.guard_home();
    let database = home.join(STORE_FILE_NAME);
    let backup = home.join("fixture-db-copy");
    Connection::open(&database)
        .unwrap()
        .execute_batch("CREATE TABLE fixture (value INTEGER); INSERT INTO fixture VALUES (1);")
        .unwrap();
    let fatal = seed_drained_fatal(home);
    let id = fatal["id"].as_str().unwrap();
    let epoch = fixture.store.direct_evidence().epoch.as_str();
    let request = |epoch: &str, identifier: &str| {
        let request = serde_json::from_value(json!({
            "guard_home": home,
            "batch": {
                "budget_ms": 500,
                "shutdown": false,
                "consumer": {"resident_generation": GENERATION, "publication": FIRST},
                "store_fatal_check": {"epoch": epoch, "id": identifier},
            },
        }))
        .unwrap();
        serde_json::from_slice::<Value>(&commit_page(&request, &fixture.store).unwrap()).unwrap()
    };

    let gate = hold_storage_gate(home, Duration::from_millis(100)).unwrap();
    let busy = request(epoch, id);
    assert_eq!(busy["store_fatal"], fatal);
    assert!(busy["store_fatal_ack"].is_null());
    assert!(busy["store_fatal_repair"].is_null());
    drop(gate);

    for reply in [request("old-epoch", id), request(epoch, "old-fatal")] {
        assert_eq!(reply["store_fatal"], fatal);
        assert!(reply["store_fatal_ack"].is_null());
    }
    fs::rename(&database, &backup).unwrap();
    let missing = request(epoch, id);
    assert_eq!(missing["store_fatal"], fatal);
    assert!(missing["store_fatal_ack"].is_null());
    assert!(missing["store_fatal_repair"].is_null());
    assert!(!database.exists());
    fs::write(&database, vec![b'x'; 4096]).unwrap();
    let corrupt = request(epoch, id);
    assert_eq!(corrupt["store_fatal"], fatal);
    assert_eq!(corrupt["store_fatal_repair"], id);
    assert!(corrupt["store_fatal_ack"].is_null());
    fs::rename(&backup, &database).unwrap();
    let healthy = request(epoch, id);
    assert_eq!(healthy["store_fatal_ack"], id);
    assert!(healthy["store_fatal"].is_null());
    let replacement = seed_drained_fatal(home);
    let retried = request(epoch, id);
    assert_eq!(retried["store_fatal_ack"], id);
    assert_eq!(retried["store_fatal"], replacement);
}

#[test]
fn live_native_recovery_quarantines_only_the_current_failure() {
    verify_native_recovery("evidence-store-native-repair", Drain::Live, false);
}

#[test]
fn shutdown_native_recovery_requires_withdrawal_before_repair_and_quiescence() {
    verify_native_recovery(
        "evidence-store-native-shutdown-repair",
        Drain::Shutdown,
        false,
    );
}

#[test]
fn candidate_shutdown_recovers_the_accepted_native_consumer_after_a_lost_reply() {
    verify_native_recovery(
        "evidence-store-candidate-shutdown-repair",
        Drain::Candidate,
        false,
    );
}

#[test]
fn candidate_shutdown_recovers_a_sealed_legacy_drain_after_a_lost_reply() {
    verify_native_recovery(
        "evidence-store-legacy-shutdown-repair",
        Drain::SealedLegacy,
        false,
    );
}

#[test]
fn shutdown_selects_the_current_failure_without_a_client_notice() {
    verify_native_recovery(
        "evidence-store-native-shutdown-selection",
        Drain::Shutdown,
        true,
    );
    verify_native_recovery(
        "evidence-store-candidate-shutdown-selection",
        Drain::Candidate,
        true,
    );
    verify_native_recovery(
        "evidence-store-legacy-shutdown-selection",
        Drain::SealedLegacy,
        true,
    );
}

#[test]
fn selecting_a_failure_requires_a_shutdown_consumer() {
    let fixture = managed_fixture("evidence-store-shutdown-selection-request");
    for batch in [
        json!({
            "budget_ms": 50, "shutdown": false, "recover_store": true,
            "consumer": {"resident_generation": GENERATION, "publication": FIRST}
        }),
        json!({"budget_ms": 50, "shutdown": true, "recover_store": true}),
    ] {
        let request = serde_json::from_value(json!({
            "guard_home": fixture.store.guard_home(), "batch": batch
        }))
        .unwrap();
        assert_eq!(
            commit_page(&request, &fixture.store).unwrap_err(),
            "direct_hook_evidence_recovery_request_invalid"
        );
    }
}

#[test]
fn native_recovery_scheduler_repairs_an_idle_writer_after_publication() {
    let fixture = managed_fixture("evidence-store-scheduled-repair");
    let _lease = bind(&fixture, FIRST);
    let home = fixture.store.guard_home();
    let database = home.join(STORE_FILE_NAME);
    let corrupt = vec![b'z'; 4096];
    fs::write(&database, &corrupt).unwrap();
    drop(hold_storage_gate(home, Duration::from_secs(1)).unwrap());
    let fatal = seed_drained_fatal(home);
    let queue = fixture.store.direct_evidence();
    assert_eq!(queue.pending_len(), 0);
    assert!(!queue.consumer.tick(&fixture.store));
    assert_eq!(drained_fatal(home), Some(fatal));
    assert_eq!(fs::read(&database).unwrap(), corrupt);

    write_ack(&fixture, FIRST);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !queue.consumer.tick(&fixture.store) {
        assert!(
            Instant::now() < deadline,
            "idle writer recovery did not finish"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(drained_fatal(home).as_ref().is_none_or(Value::is_null));
    assert!(matches!(
        observe_store_health(&database, deadline),
        ObservedStoreHealth::Healthy
    ));
}

#[test]
fn consumer_can_confirm_watcher_recovery_for_the_exact_healthy_store() {
    let fixture = managed_fixture("evidence-store-watcher-repair");
    let _lease = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    let store = &fixture.store;
    let home = store.guard_home();
    let database = home.join(STORE_FILE_NAME);
    fs::write(&database, [b'x'; 4096]).unwrap();
    drop(hold_storage_gate(home, Duration::from_secs(1)).unwrap());
    let fatal = seed_drained_fatal(home);
    let id = fatal["id"].as_str().unwrap();
    let expected = FatalAcknowledgement {
        epoch: store.direct_evidence().epoch.clone(),
        id: id.to_owned(),
    };
    start_test_run_watcher(home);
    let deadline = Instant::now() + Duration::from_secs(10);
    while drained_fatal(home) != Some(Value::Null) {
        assert!(Instant::now() < deadline, "watcher did not finish recovery");
        std::thread::sleep(Duration::from_millis(10));
    }

    let saved = home.join("recovered.db");
    let gate = hold_storage_gate(home, Duration::from_secs(1)).unwrap();
    fs::rename(&database, &saved).unwrap();
    Connection::open(&database)
        .unwrap()
        .execute_batch("CREATE TABLE unrelated (value INTEGER);")
        .unwrap();
    drop(gate);
    let verify = || {
        check_and_recover(
            store,
            FIRST,
            &expected,
            &Mutex::new(None),
            &mut None,
            false,
            Instant::now() + Duration::from_secs(1),
        )
    };
    assert!(matches!(verify(), Outcome::Pending));
    fs::rename(&saved, &database).unwrap();
    assert!(matches!(verify(), Outcome::Acknowledged(ack) if ack == id));
}

#[test]
fn resident_acknowledges_a_replacement_verified_by_another_recovery_worker() {
    let fixture = managed_fixture("evidence-store-external-repair");
    let _lease = bind(&fixture, FIRST);
    let home = fixture.store.guard_home();
    fs::write(home.join(STORE_FILE_NAME), vec![b'x'; 4096]).unwrap();
    drop(hold_storage_gate(home, Duration::from_secs(1)).unwrap());
    let fatal = seed_drained_fatal(home);
    assert!(crate::sqlite_store_probe::recover_evidence_store(
        &home.canonicalize().unwrap(),
        fatal["code"].as_str().unwrap(),
        fatal["store_key"].as_str().unwrap(),
        Duration::from_secs(5),
    ));
    write_ack(&fixture, FIRST);
    wait_for_resident_recovery(&fixture.store);
    assert!(drained_fatal(home).as_ref().is_none_or(Value::is_null));
}

#[test]
fn a_corrupt_replacement_gets_a_fresh_failure_and_is_repaired() {
    verify_newly_observed_corruption("evidence-store-failed-replacement", true);
}

#[test]
fn corruption_refreshes_a_stale_key_for_the_original_file() {
    verify_newly_observed_corruption("evidence-store-modified-original", false);
}

fn verify_newly_observed_corruption(fixture_name: &str, replace_first: bool) {
    let fixture = managed_fixture(fixture_name);
    let _lease = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    let store = &fixture.store;
    let home = store.guard_home();
    let database = home.join(STORE_FILE_NAME);
    fs::write(&database, [b'x'; 4096]).unwrap();
    drop(hold_storage_gate(home, Duration::from_secs(1)).unwrap());
    let fatal = seed_drained_fatal(home);
    let expected = FatalAcknowledgement {
        epoch: store.direct_evidence().epoch.clone(),
        id: fatal["id"].as_str().unwrap().to_owned(),
    };
    let mut recovery = replace_first.then(|| {
        let proof = recover_evidence_store_identity(
            &home.canonicalize().unwrap(),
            fatal["code"].as_str().unwrap(),
            fatal["store_key"].as_str().unwrap(),
            Duration::from_secs(5),
        )
        .unwrap();
        let (_, completion) = mpsc::channel();
        Recovery {
            id: expected.id.clone(),
            completion,
            repaired: Some(proof),
        }
    });
    fs::write(&database, [b'z'; 8192]).unwrap();
    assert!(matches!(
        check_and_recover(
            store,
            FIRST,
            &expected,
            &Mutex::new(None),
            &mut recovery,
            false,
            Instant::now() + Duration::from_secs(5),
        ),
        Outcome::Pending
    ));
    assert!(recovery.is_none());
    let newer = drained_fatal(home).unwrap();
    assert_ne!(newer["id"], fatal["id"]);
    assert_eq!(
        newer["store_key"],
        evidence_store_key(&database).unwrap().unwrap()
    );
    assert!(!acknowledge_current_drained_fatal(home, &expected.id));
    wait_for_resident_recovery(store);
    assert!(drained_fatal(home).as_ref().is_none_or(Value::is_null));
}

fn wait_for_resident_recovery(store: &PolicySnapshotStore) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !store.direct_evidence().consumer.tick(store) {
        assert!(
            Instant::now() < deadline,
            "evidence recovery did not finish"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[derive(Clone, Copy)]
enum Drain {
    Live,
    Shutdown,
    Candidate,
    SealedLegacy,
}

fn verify_native_recovery(fixture_name: &str, drain: Drain, select_failure: bool) {
    let fixture = managed_fixture(fixture_name);
    let lease = (!matches!(drain, Drain::SealedLegacy)).then(|| {
        let lease = bind(&fixture, FIRST);
        write_ack(&fixture, FIRST);
        lease
    });
    let shutdown = !matches!(drain, Drain::Live);
    let home = fixture.store.guard_home();
    let database = home.join(STORE_FILE_NAME);
    let corrupt = vec![b'x'; 4096];
    fs::write(&database, &corrupt).unwrap();
    let gate = hold_storage_gate(home, Duration::from_secs(1)).unwrap();
    let fatal = seed_drained_fatal(home);
    let id = fatal["id"].as_str().unwrap();
    let epoch = fixture.store.direct_evidence().epoch.as_str();
    let submit = |epoch: &str, id: &str| {
        let mut batch = json!({"budget_ms": 2000, "shutdown": shutdown, "recover_store": true});
        if !select_failure {
            batch["store_fatal_check"] = json!({"epoch": epoch, "id": id});
        }
        match drain {
            Drain::Live | Drain::Shutdown => {
                batch["consumer"] =
                    json!({"resident_generation": GENERATION, "publication": FIRST});
            }
            Drain::Candidate | Drain::SealedLegacy => {
                batch["consumer_candidates"] =
                    json!({"resident_generation": GENERATION, "attempted": FIRST});
            }
        }
        let request = serde_json::from_value(json!({"guard_home": home, "batch": batch})).unwrap();
        commit_page(&request, &fixture.store)
    };
    let lease = if shutdown && lease.is_some() {
        assert!(submit(epoch, id).is_err());
        fs::remove_file(ack_path(&fixture)).unwrap();
        drop(lease);
        None
    } else {
        lease
    };
    let request = |epoch, id| serde_json::from_slice::<Value>(&submit(epoch, id).unwrap()).unwrap();

    let busy = request(epoch, id);
    assert_eq!(busy["store_fatal"], fatal);
    assert!(busy["store_fatal_repair"].is_null());
    assert!(busy["store_fatal_ack"].is_null());
    drop(gate);
    if !select_failure {
        for rejected in [request("old-epoch", id), request(epoch, "old-fatal")] {
            assert_eq!(rejected["store_fatal"], fatal);
            assert!(rejected["store_fatal_ack"].is_null());
        }
    }
    assert_eq!(fs::read(&database).unwrap(), corrupt);

    let saved = home.join("original-corrupt.db");
    fs::rename(&database, &saved).unwrap();
    Connection::open(&database)
        .unwrap()
        .execute_batch("CREATE TABLE unrelated (value INTEGER);")
        .unwrap();
    let unrelated = request(epoch, id);
    assert_eq!(unrelated["store_fatal"], fatal);
    assert!(unrelated["store_fatal_ack"].is_null());
    fs::rename(&saved, &database).unwrap();

    let scheduled = request(epoch, id);
    assert!(scheduled["store_fatal_ack"].is_null());
    let deadline = Instant::now() + Duration::from_secs(10);
    let recovered = loop {
        let observed = request(epoch, id);
        if !observed["store_fatal_ack"].is_null() || Instant::now() >= deadline {
            break observed;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(recovered["store_fatal_ack"], id);
    assert!(recovered["store_fatal"].is_null());
    if matches!(drain, Drain::SealedLegacy) {
        assert_eq!(recovered["legacy_quiesced"], true);
    } else if shutdown {
        assert_eq!(recovered["consumer"]["quiesced"], true);
    }
    let repeated = request(epoch, id);
    if select_failure {
        assert!(repeated["store_fatal_ack"].is_null());
    } else {
        assert_eq!(repeated["store_fatal_ack"], id);
    }
    let quarantined = fs::read_dir(home)
        .unwrap()
        .filter_map(Result::ok)
        .find(|entry| {
            let name = entry.file_name();
            name.to_string_lossy()
                .strip_prefix("guard.db.corrupt-")
                .is_some_and(crate::store_quarantine_forensics::quarantine_id_is_valid)
        })
        .unwrap();
    assert_eq!(fs::read(quarantined.path()).unwrap(), corrupt);
    drop(lease);
}

#[test]
fn live_health_check_cannot_finish_against_a_replaced_consumer() {
    let fixture = managed_fixture("evidence-store-health-replaced");
    let _first = bind(&fixture, FIRST);
    write_ack(&fixture, FIRST);
    let original = fixture
        .store
        .evidence_consumer_binding(FIRST, false)
        .unwrap();
    assert_eq!(
        fixture
            .store
            .with_current_evidence_consumer(&original, false, || 1),
        Some(1)
    );
    let _second = bind(&fixture, SECOND);
    write_ack(&fixture, SECOND);
    assert_eq!(
        fixture
            .store
            .with_current_evidence_consumer(&original, false, || 1),
        None
    );
}
