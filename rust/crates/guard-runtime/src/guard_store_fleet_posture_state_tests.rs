//! The fleet posture settings, full-inventory request and last-sent rows.

use serde_json::json;

use super::*;
use crate::guard_store_db::StoreError;

const NOW: &str = "2026-09-28T00:00:00+00:00";
const BEFORE: &str = "2026-09-27T23:00:00+00:00";

fn store() -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .execute_batch(
            "create table sync_state (
               state_key text primary key, payload_json text not null,
               updated_at text not null);",
        )
        .unwrap();
    connection
}

fn put(connection: &Connection, key: &str, payload: &str) {
    connection
        .execute(
            "insert or replace into sync_state values (?1, ?2, ?3)",
            rusqlite::params![key, payload, BEFORE],
        )
        .unwrap();
}

fn row(connection: &Connection, key: &str) -> Option<(Value, String)> {
    connection
        .query_row(
            "select payload_json, updated_at from sync_state where state_key = ?1",
            [key],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .ok()
        .map(|(payload, at)| (serde_json::from_str(&payload).unwrap(), at))
}

fn call(
    connection: &Connection,
    op: fn(&Connection, &Args<'_>) -> StoreResult<Value>,
    args: Value,
) -> StoreResult<Value> {
    let Value::Object(args) = args else {
        unreachable!()
    };
    op(connection, &Args(&args))
}

fn state(connection: &Connection) -> Value {
    call(connection, state_method, json!({})).unwrap()
}

fn refusal(result: StoreResult<Value>) -> String {
    match result {
        Err(StoreError::Value(code)) => code,
        Err(StoreError::Invalid(code)) => code.to_owned(),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn an_empty_store_reports_nothing() {
    let connection = store();
    assert_eq!(
        state(&connection),
        json!({"opted_out": false, "full_inventory_requested": false, "last_sent": null})
    );
}

#[test]
fn status_projection_reads_one_snapshot_and_omits_inventory_items() {
    assert!(crate::guard_store_op::method_is_snapshot_for_test(
        "fleet_posture_state"
    ));
    let connection = store();
    let status = || {
        call(
            &connection,
            state_method,
            json!({"status_projection": true}),
        )
        .unwrap()
    };
    assert_eq!(
        status(),
        json!({
            "opted_out": false,
            "full_inventory_requested": false,
            "last_sent_status": null,
        })
    );
    put(&connection, SETTINGS_KEY, r#"{"enabled": false}"#);
    put(&connection, FORCE_FULL_KEY, r#"{"source": "example"}"#);
    put(&connection, LAST_SENT_KEY, "{}");
    assert_eq!(status()["last_sent_status"], Value::Null);
    put(
        &connection,
        LAST_SENT_KEY,
        r#"{
            "sentAt": "sent-at", "mode": "full", "inventoryDigest": "digest",
            "inventoryItemsTracked": 7, "payloadBytes": 123, "items": {"synthetic": "unprojected"},
            "tools": {"codex": "protected"},
            "summary": {"client": {"version": "0.1.0"}, "policy": {"status": "active", "appliedBundleVersion": 4}}
        }"#,
    );
    let before_read = connection.total_changes();
    assert_eq!(
        status(),
        json!({
            "opted_out": true,
            "full_inventory_requested": true,
            "last_sent_status": {
                "sent_at": "sent-at", "inventory_mode": "full", "inventory_digest": "digest",
                "inventory_items_tracked": 7, "payload_bytes": 123, "client_version": "0.1.0",
                "tools": {"codex": "protected"}, "policy_status": "active", "policy_bundle_version": 4
            }
        })
    );
    assert_eq!(
        state(&connection)["last_sent"]["items"]["synthetic"],
        "unprojected"
    );
    assert_eq!(connection.total_changes(), before_read);
}

#[test]
fn only_an_explicit_false_opts_out() {
    let connection = store();
    for (payload, opted_out) in [
        (r#"{"enabled": false}"#, true),
        (r#"{"enabled": true}"#, false),
        (r#"{"enabled": 0}"#, false),
        (r#"{}"#, false),
        (r#"[false]"#, false),
        ("not json", false),
    ] {
        put(&connection, SETTINGS_KEY, payload);
        assert_eq!(
            state(&connection)["opted_out"],
            json!(opted_out),
            "{payload}"
        );
    }
}

#[test]
fn setting_reporting_writes_the_record_and_returns_it() {
    let connection = store();
    let answer = call(
        &connection,
        set_reporting_method,
        json!({"enabled": false, "now": NOW}),
    )
    .unwrap();
    let record = json!({"enabled": false, "updatedAt": NOW});
    assert_eq!(answer, json!({"record": record}));
    assert_eq!(
        row(&connection, SETTINGS_KEY),
        Some((record, NOW.to_owned()))
    );
    assert_eq!(state(&connection)["opted_out"], json!(true));
    call(
        &connection,
        set_reporting_method,
        json!({"enabled": true, "now": NOW}),
    )
    .unwrap();
    assert_eq!(state(&connection)["opted_out"], json!(false));
}

#[test]
fn a_full_inventory_request_counts_only_while_the_row_is_a_non_empty_object() {
    let connection = store();
    call(
        &connection,
        request_full_method,
        json!({"source": "cli", "now": NOW}),
    )
    .unwrap();
    assert_eq!(
        row(&connection, FORCE_FULL_KEY),
        Some((json!({"requestedAt": NOW, "source": "cli"}), NOW.to_owned()))
    );
    assert_eq!(state(&connection)["full_inventory_requested"], json!(true));
    for payload in ["{}", "[1]", "null"] {
        put(&connection, FORCE_FULL_KEY, payload);
        assert_eq!(
            state(&connection)["full_inventory_requested"],
            json!(false),
            "{payload}"
        );
    }
}

#[test]
fn the_last_sent_snapshot_reads_back_even_when_empty() {
    let connection = store();
    put(&connection, LAST_SENT_KEY, "{}");
    assert_eq!(state(&connection)["last_sent"], json!({}));
    put(&connection, LAST_SENT_KEY, r#"[{"items": {}}]"#);
    assert_eq!(state(&connection)["last_sent"], Value::Null);
}

#[test]
fn committing_an_advancing_report_clears_a_pending_request() {
    let connection = store();
    put(
        &connection,
        FORCE_FULL_KEY,
        r#"{"requestedAt": "x", "source": "cloud"}"#,
    );
    let next = json!({"items": {"a": "1"}, "sentAt": NOW});
    let answer = call(
        &connection,
        commit_sent_method,
        json!({"next_state": next, "advanced_inventory": true, "now": NOW}),
    )
    .unwrap();
    assert_eq!(answer, json!({"cleared_full_inventory_request": true}));
    assert_eq!(
        row(&connection, LAST_SENT_KEY),
        Some((next.clone(), NOW.to_owned()))
    );
    assert_eq!(
        row(&connection, FORCE_FULL_KEY),
        Some((json!({}), NOW.to_owned()))
    );
    assert_eq!(state(&connection)["last_sent"], next);
}

#[test]
fn committing_leaves_the_request_alone_unless_the_inventory_advanced() {
    let connection = store();
    let request = json!({"requestedAt": "x", "source": "cloud"});
    put(&connection, FORCE_FULL_KEY, &request.to_string());
    let answer = call(
        &connection,
        commit_sent_method,
        json!({"next_state": {"items": {}}, "advanced_inventory": false, "now": NOW}),
    )
    .unwrap();
    assert_eq!(answer, json!({"cleared_full_inventory_request": false}));
    assert_eq!(
        row(&connection, FORCE_FULL_KEY),
        Some((request, BEFORE.to_owned()))
    );
}

#[test]
fn committing_without_a_pending_request_writes_no_request_row() {
    let connection = store();
    let answer = call(
        &connection,
        commit_sent_method,
        json!({"next_state": {"items": {}}, "advanced_inventory": true, "now": NOW}),
    )
    .unwrap();
    assert_eq!(answer, json!({"cleared_full_inventory_request": false}));
    assert_eq!(row(&connection, FORCE_FULL_KEY), None);
}

#[test]
fn chunked_items_are_joined_into_one_object() {
    let connection = store();
    call(
        &connection,
        commit_sent_method,
        json!({
            "next_state": {"items": [{"a": "1"}, {"b": "2"}], "sentAt": NOW},
            "advanced_inventory": false,
            "now": NOW,
        }),
    )
    .unwrap();
    assert_eq!(
        row(&connection, LAST_SENT_KEY),
        Some((
            json!({"items": {"a": "1", "b": "2"}, "sentAt": NOW}),
            NOW.to_owned()
        ))
    );
}

#[test]
fn every_method_is_dispatched() {
    let connection = store();
    for method in [
        "fleet_posture_state",
        "set_fleet_posture_reporting",
        "request_full_fleet_inventory",
        "commit_fleet_posture_sent",
    ] {
        assert!(handles(method), "{method}");
    }
    assert!(!handles("get_sync_payload"));
    let Value::Object(args) = json!({}) else {
        unreachable!()
    };
    assert_eq!(
        dispatch(&connection, "fleet_posture_state", &Args(&args)).unwrap()["opted_out"],
        json!(false)
    );
}

#[test]
fn malformed_inputs_are_refused_without_a_write() {
    let connection = store();
    for (op, args, code) in [
        (
            set_reporting_method as fn(&Connection, &Args<'_>) -> StoreResult<Value>,
            json!({"enabled": "no", "now": NOW}),
            "invalid_enabled",
        ),
        (set_reporting_method, json!({"now": NOW}), "invalid_enabled"),
        (
            request_full_method,
            json!({"source": "", "now": NOW}),
            "invalid_source",
        ),
        (request_full_method, json!({"now": NOW}), "invalid_source"),
        (
            commit_sent_method,
            json!({"next_state": [1], "advanced_inventory": true, "now": NOW}),
            "invalid_next_state",
        ),
        (
            commit_sent_method,
            json!({"advanced_inventory": true, "now": NOW}),
            "invalid_next_state",
        ),
        (
            commit_sent_method,
            json!({"next_state": {"items": [{"a": "1"}, 2]}, "now": NOW}),
            "invalid_next_state",
        ),
    ] {
        assert_eq!(refusal(call(&connection, op, args)), code);
    }
    assert_eq!(
        connection
            .query_row("select count(*) from sync_state", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

fn cli_view(connection: &Connection, managed: bool) -> Value {
    call(
        connection,
        state_method,
        json!({
            "status_projection": true,
            "cli_status": {"managed": managed, "generated_at": NOW},
        }),
    )
    .unwrap()
}

#[test]
fn cli_status_combines_old_views_without_transporting_unrelated_rows() {
    let connection = store();
    assert_eq!(
        cli_view(&connection, false),
        json!({
            "generated_at": NOW, "last_sync_at": null,
            "fleet_posture": {"reporting":"full","managed":false,"opt_out_ignored":false,
                "full_inventory_requested":false,"last_sent":null}
        })
    );
    put(&connection, SETTINGS_KEY, r#"{"enabled":false}"#);
    put(&connection, FORCE_FULL_KEY, r#"{"source":"fixture"}"#);
    put(
        &connection,
        LAST_SENT_KEY,
        r#"{"tools":{"pi":true,"codex":"protected"},"items":{"private":"never-project"}}"#,
    );
    put(
        &connection,
        "sync_summary",
        r#"{"synced_at":"old-sync","private":"never-project"}"#,
    );
    put(&connection, "receipt_sync_cursor", r#"{"synced_at":"cursor"}"#);
    put(
        &connection,
        "guard_cloud_review_sync_state",
        r#"{"private":"never-project"}"#,
    );
    let before = connection.total_changes();
    for managed in [false, true] {
        let actual = cli_view(&connection, managed);
        let old = call(&connection, state_method, json!({"status_projection":true})).unwrap();
        let cloud = crate::guard_store_cloud_status_rows::rows_method(&connection).unwrap();
        assert_eq!(actual["last_sync_at"], cloud["last_sync_at"]);
        assert_eq!(actual["fleet_posture"]["last_sent"], old["last_sent_status"]);
        assert_eq!(
            actual["fleet_posture"]["reporting"],
            if managed { "full" } else { "minimal" }
        );
        assert_eq!(actual["fleet_posture"]["opt_out_ignored"], managed);
        assert_eq!(actual["fleet_posture"]["full_inventory_requested"], true);
        assert!(!actual.to_string().contains("never-project"));
    }
    assert_eq!(connection.total_changes(), before);
    put(&connection, SETTINGS_KEY, "not json");
    put(&connection, FORCE_FULL_KEY, "[]");
    put(&connection, LAST_SENT_KEY, "{}");
    put(&connection, "sync_summary", r#"{"synced_at":42}"#);
    let actual = cli_view(&connection, false);
    assert_eq!(actual["last_sync_at"], "cursor");
    assert_eq!(actual["fleet_posture"]["reporting"], "full");
    assert_eq!(actual["fleet_posture"]["last_sent"], Value::Null);
    assert_eq!(actual["fleet_posture"]["full_inventory_requested"], false);
}

#[test]
fn cli_status_requires_the_exact_view_and_runs_inside_one_snapshot() {
    assert!(crate::guard_store_op::method_is_snapshot_for_test("fleet_posture_state"));
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store.db");
    let reader = Connection::open(&path).unwrap();
    reader
        .execute_batch(
            "pragma journal_mode=WAL;
             create table sync_state (
                 state_key text primary key,
                 payload_json text not null,
                 updated_at text not null
             );",
        )
        .unwrap();
    put(&reader, SETTINGS_KEY, r#"{"enabled":false}"#);
    put(&reader, "sync_summary", r#"{"synced_at":"old"}"#);
    let mut writer = Connection::open(&path).unwrap();
    reader.execute_batch("begin").unwrap();
    assert_eq!(
        object_row(&reader, SETTINGS_KEY).unwrap().unwrap()["enabled"],
        false
    );
    {
        let tx = writer.transaction().unwrap();
        put(&tx, SETTINGS_KEY, r#"{"enabled":true}"#);
        put(&tx, "sync_summary", r#"{"synced_at":"new"}"#);
        tx.commit().unwrap();
    }
    let old = cli_view(&reader, false);
    assert_eq!(old["fleet_posture"]["reporting"], "minimal");
    assert_eq!(old["last_sync_at"], "old");
    reader.execute_batch("rollback").unwrap();
    let new = cli_view(&reader, false);
    assert_eq!(new["fleet_posture"]["reporting"], "full");
    assert_eq!(new["last_sync_at"], "new");
    let before = reader.total_changes();
    // Old callers omit the new field; both old response shapes stay intact.
    let raw = call(&reader, state_method, json!({})).unwrap();
    assert!(raw.get("last_sent").is_some());
    let legacy = call(&reader, state_method, json!({"status_projection": true})).unwrap();
    assert!(legacy.get("last_sent_status").is_some());
    for args in [
        json!({"status_projection": true, "cli_status": null}),
        json!({"status_projection": true, "cli_status": []}),
        json!({"status_projection": true, "cli_status": {}}),
        json!({"status_projection": true, "cli_status": {"managed": null, "generated_at": NOW}}),
        json!({"status_projection": true, "cli_status": {"managed": false, "generated_at": null}}),
        json!({"status_projection": null, "cli_status": {"managed": false, "generated_at": NOW}}),
        json!({"cli_status": {"managed": false, "generated_at": NOW}}),
        json!({"status_projection": true, "cli_status": {"managed": 1, "generated_at": NOW}}),
        json!({
            "status_projection": true,
            "cli_status": {"managed": false, "generated_at": NOW, "foreign": 1}
        }),
    ] {
        assert_eq!(
            refusal(call(&reader, state_method, args)),
            "invalid_cli_status"
        );
    }
    assert_eq!(reader.total_changes(), before);
}
