//! A contained run the sink reports as failed reaches the live writer as a
//! failed activity and a `contained_run_failed` event, and never starts one.

use serde_json::{json, Value};

use super::{activity_rows, call, store_home};

fn failure(payload: Option<Value>) -> Value {
    let mut action = json!({
        "action": "submit_contained_failure",
        "harness": "omp",
        "kind": "workspace-contained-v1",
        "reason_code": "pytest_restricted_external_pythonpath",
        "exit_code": 126,
    });
    if let Some(payload) = payload {
        action["payload"] = payload;
    }
    action
}

fn call_payload() -> Value {
    json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_use_id": "call-1",
        "tool_input": {"command": "pytest"},
    })
}

#[test]
fn a_contained_failure_is_recorded_as_a_failed_activity_and_an_event() {
    let home = store_home("writer-op-contained", "record_basic");
    // Use the real writer without starting its competing slot watcher,
    // as the fatal-carry test below does. Live submission never waits on
    // a busy slot, so starting the watcher here makes this test racy.
    super::super::registry::install_unwatched_test_writer(&home, "guard");
    super::super::while_slot_busy(&home, || {
        let busy = call(&home, failure(Some(call_payload())));
        assert_eq!(busy["status"], json!("ok"), "{busy}");
        assert_eq!(busy["payload"]["queued"], json!(false), "{busy}");
        assert_eq!(busy["payload"]["activity_queued"], json!(false), "{busy}");
        assert_eq!(busy["payload"]["store_fatal"], Value::Null, "{busy}");
    });

    let recorded = call(&home, failure(Some(call_payload())));
    assert_eq!(recorded["status"], json!("ok"), "{recorded}");
    assert_eq!(recorded["payload"]["queued"], json!(true), "{recorded}");
    assert_eq!(
        recorded["payload"]["activity_queued"],
        json!(true),
        "{recorded}"
    );

    let stopped = call(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
    assert_eq!(stopped["payload"]["drained"], json!(true));
    let rows = activity_rows(&home);
    let rows = rows.as_array().expect("rows");
    assert_eq!(rows.len(), 1, "one activity row: {rows:?}");
    assert_eq!(rows[0]["harness"], json!("omp"));
    assert_eq!(rows[0]["hook_phase"], json!("post_failure"), "{rows:?}");
}

#[test]
fn a_failure_without_a_call_still_queues_its_event() {
    let home = store_home("writer-op-contained-bare", "record_basic");
    call(&home, json!({"action": "start"}));
    let recorded = call(&home, failure(None));
    assert_eq!(recorded["payload"]["queued"], json!(true));
    assert_eq!(recorded["payload"]["activity_queued"], json!(false));
    call(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
    assert_eq!(activity_rows(&home), json!([]));
}

#[test]
fn a_contained_failure_never_starts_a_writer() {
    let home = store_home("writer-op-contained-idle", "record_basic");
    let recorded = call(&home, failure(Some(call_payload())));
    assert_eq!(recorded["payload"]["queued"], json!(false));
    assert_eq!(recorded["payload"]["activity_queued"], json!(false));
    let stats = call(&home, json!({"action": "stats"}));
    assert_eq!(stats["payload"]["started"], json!(false));
}

#[test]
fn a_contained_failure_must_name_its_harness_kind_and_reason() {
    let home = store_home("writer-op-contained-names", "record_basic");
    for (field, value) in [
        ("harness", ""),
        ("kind", "two words"),
        ("reason_code", &*"x".repeat(129)),
    ] {
        let mut action = failure(None);
        action[field] = Value::String(value.to_owned());
        let refused = call(&home, action);
        assert_eq!(refused["status"], json!("error"));
        assert_eq!(refused["code"], json!("invalid_contained_failure"));
    }
}

/// The fallback client recovers from a store failure only when a reply
/// carries it, so the contained failure's reply hands on the live writer's.
#[test]
fn a_contained_failure_carries_the_live_writers_store_failure() {
    let home = store_home("writer-op-contained-fatal", "record_basic");
    // Build the same real writer without its competing background watcher.
    // The live submission itself starts the watcher after taking this slot.
    super::super::registry::install_unwatched_test_writer(&home, "guard");
    {
        let slot = super::super::slot(&std::fs::canonicalize(&home).unwrap());
        let held = slot.writer.lock().unwrap();
        let resident = held.as_ref().expect("the start built a writer");
        resident.fatal.record("native_guard_store_sqlite_corrupt");
    }
    // A busy slot is a deliberate nonblocking refusal, not a lost notice.
    super::super::while_slot_busy(&home, || {
        let busy = call(&home, failure(None));
        assert_eq!(busy["payload"]["queued"], json!(false), "{busy}");
        assert_eq!(busy["payload"]["store_fatal"], Value::Null, "{busy}");
    });
    let recorded = call(&home, failure(None));
    assert_eq!(recorded["payload"]["queued"], json!(true), "{recorded}");
    assert_eq!(
        recorded["payload"]["store_fatal"]["code"],
        json!("native_guard_store_sqlite_corrupt"),
        "{recorded}"
    );
    call(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
}

/// A run the sink saved as finished is stored by the writer's next drain as
/// one `contained_run_finished` event carrying codes and counts only.
#[test]
fn a_saved_finished_run_becomes_one_event() {
    use super::super::contained_failure::run::{record, ContainedRun};

    let home = store_home("writer-op-contained-finished", "record_basic");
    rusqlite::Connection::open(home.join("guard.db"))
        .unwrap()
        .execute_batch(
            "create table if not exists guard_events (event_id integer primary key autoincrement, \
             event_name text not null, payload_json text not null, occurred_at text not null)",
        )
        .unwrap();
    let saved = ContainedRun::started(
        "0123456789abcdef0123456789abcdef".to_owned(),
        "2026-01-02T03:04:05.000000+00:00".to_owned(),
        "omp",
        "unknown",
        1_000,
    )
    .finished(
        "2026-01-02T03:04:05.250000+00:00".to_owned(),
        "workspace-contained-v1",
        1,
        250,
        1_250,
        true,
    );
    assert!(record(&std::fs::canonicalize(&home).unwrap(), &saved));
    call(&home, json!({"action": "start"}));
    let stopped = call(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
    assert_eq!(stopped["payload"]["drained"], json!(true), "{stopped}");

    let connection = rusqlite::Connection::open(home.join("guard.db")).unwrap();
    let rows: Vec<String> = connection
        .prepare(
            "select payload_json from guard_events where event_name = 'contained_run_finished'",
        )
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let [payload] = rows.try_into().expect("one finished-run event");
    let payload: Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(
        payload,
        json!({
            "run_id": "0123456789abcdef0123456789abcdef",
            "harness": "omp",
            "kind": "workspace-contained-v1",
            "exit_code": 1,
            "exit_class": "failure",
            "duration_ms": 250,
            // The collector was not listening when this run started.
            "denial_capture": "unavailable",
            "denial_count": null,
        })
    );
}
