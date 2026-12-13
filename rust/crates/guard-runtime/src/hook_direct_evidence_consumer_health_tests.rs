use std::fs;

use rusqlite::Connection;
use serde_json::{json, Value};

use super::super::super::commit_page;
use super::super::tests::{bind, managed_fixture, write_ack, FIRST, GENERATION, SECOND};
use super::*;
use crate::hook_evidence_store_gate::hold_storage_gate;
use crate::hook_evidence_writer_op::seed_drained_fatal;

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
            .with_current_evidence_consumer(&original, || 1),
        Some(1)
    );
    let _second = bind(&fixture, SECOND);
    write_ack(&fixture, SECOND);
    assert_eq!(
        fixture
            .store
            .with_current_evidence_consumer(&original, || 1),
        None
    );
}
