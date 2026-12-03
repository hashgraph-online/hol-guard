//! BP-T060: a relay session's catalog report records a browser driver's
//! profiled tools in its schema ledger (`record_catalog`).

use serde_json::{json, Value};

use super::*;

const SERVER_IDENTITY: &str = "server-identity-example";

fn filed(tool: &str) -> Value {
    json!({
        "version": 1,
        "intent": "browser.interact",
        "operation": tool,
        "target_origin": "https://shop.example.test",
        "mcp_server_name": "playwright",
        "mcp_server_identity_hash": SERVER_IDENTITY,
        "mcp_tool_name": tool,
    })
}

fn catalog_intent(tool: &str, schema: &Value) -> Value {
    let identity = guard_command::mcp_decision::build_mcp_tool_identity(
        SERVER_IDENTITY,
        tool,
        Some(schema),
        None,
    );
    let mut intent = filed(tool);
    intent["mcp_schema_hash"] = json!(identity.schema_hash);
    intent
}

#[test]
fn a_reported_catalog_covers_the_first_call_of_an_unused_tool() {
    let home = tempfile::tempdir().expect("home");
    let schema = json!({"type": "object", "properties": {"key": {"type": "string"}}});
    let navigate = catalog_intent("browser_navigate", &json!({"type": "object"}));
    let seeded = driver_identity_hash(home.path(), &navigate).expect("filed");
    let press = catalog_intent("browser_press_key", &schema);
    let asked = need("initial", press.as_object().unwrap()).unwrap();
    let snapshot = open(home.path()).expect("store");
    // Nothing filed a press_key call yet, so the read-only decision finds no
    // driver identity and no site grant can apply.
    assert_eq!(
        answer(Some(&snapshot), None, &asked),
        Some(json!({"driver_identity_hash": null}))
    );
    let tools = [
        json!({"name": "browser_press_key", "inputSchema": schema}),
        json!({"name": "browser_navigate", "inputSchema": {"type": "object"}}),
        json!({"name": "unmapped_helper", "inputSchema": {"type": "object"}}),
        json!({"description": "no name"}),
    ];
    assert_eq!(
        record_catalog(home.path(), "playwright", SERVER_IDENTITY, &tools).expect("catalog"),
        2
    );
    assert_eq!(
        answer(Some(&snapshot), None, &asked),
        Some(json!({ "driver_identity_hash": seeded }))
    );
    // A catalog that changes a recorded schema ends the driver's grants.
    let changed = [json!({"name": "browser_press_key", "inputSchema": {"type": "object"}})];
    assert_eq!(
        record_catalog(home.path(), "playwright", SERVER_IDENTITY, &changed).expect("catalog"),
        1
    );
    assert_ne!(driver_identity_hash(home.path(), &navigate), Some(seeded));
}

#[test]
fn a_catalog_the_ledger_already_holds_writes_nothing() {
    let home = tempfile::tempdir().expect("home");
    let tools = [
        json!({"name": "browser_press_key", "inputSchema": {"type": "object"}}),
        json!({"name": "browser_navigate", "inputSchema": {"type": "object"}}),
    ];
    assert_eq!(
        record_catalog(home.path(), "playwright", SERVER_IDENTITY, &tools).expect("catalog"),
        2
    );
    // Another writer holds the store, as a decision filing its first call
    // does. A session reporting the same catalog only reads, so it is not
    // held up and still answers every tool covered.
    let writer = open(home.path()).expect("writer");
    writer.execute_batch("begin immediate").expect("write lock");
    assert_eq!(
        record_catalog(home.path(), "playwright", SERVER_IDENTITY, &tools).expect("catalog"),
        2
    );
    // A changed schema has to write, so it waits for the writer and records
    // nothing while the lock is held.
    let changed = [json!({"name": "browser_press_key", "inputSchema": {"type": "string"}})];
    assert!(record_catalog(home.path(), "playwright", SERVER_IDENTITY, &changed).is_none());
    writer.execute_batch("rollback").expect("release");
    assert_eq!(
        record_catalog(home.path(), "playwright", SERVER_IDENTITY, &changed).expect("catalog"),
        1
    );
}

#[test]
fn a_catalog_no_profile_maps_opens_no_store() {
    let home = tempfile::tempdir().expect("home");
    let tools = [json!({"name": "read_file", "inputSchema": {"type": "object"}})];
    assert_eq!(
        record_catalog(home.path(), "filesystem", SERVER_IDENTITY, &tools),
        Some(0)
    );
    assert!(!home.path().join(STORE_FILE_NAME).exists());
}

#[test]
fn immediate_transaction_avoids_wal_snapshot_upgrade_failure() {
    let home = tempfile::tempdir().expect("home");
    let database = home.path().join("catalog-race.sqlite");
    let first = rusqlite::Connection::open(&database).expect("first connection");
    first.busy_timeout(BUSY_TIMEOUT).expect("first timeout");
    first
        .execute_batch(
            "pragma journal_mode = wal; \
             create table catalog_probe (value integer not null); \
             insert into catalog_probe values (1);",
        )
        .expect("initialize WAL database");
    let second = rusqlite::Connection::open(&database).expect("second connection");
    second.busy_timeout(BUSY_TIMEOUT).expect("second timeout");

    let deferred = rusqlite::Transaction::new_unchecked(
        &first,
        rusqlite::TransactionBehavior::Deferred,
    )
    .expect("deferred transaction");
    let value: i64 = deferred
        .query_row("select value from catalog_probe", [], |row| row.get(0))
        .expect("read initial value");
    assert_eq!(value, 1);
    second
        .execute("update catalog_probe set value = 2", [])
        .expect("second connection commits");
    let error = deferred
        .execute("update catalog_probe set value = 3", [])
        .expect_err("stale WAL snapshot must not upgrade");
    match error {
        rusqlite::Error::SqliteFailure(code, _) => assert_eq!(code.extended_code, 517),
        other => panic!("expected SQLITE_BUSY_SNAPSHOT, got {other}"),
    }
    deferred.rollback().expect("rollback stale snapshot");

    let immediate = rusqlite::Transaction::new_unchecked(
        &first,
        rusqlite::TransactionBehavior::Immediate,
    )
    .expect("immediate transaction");
    immediate
        .execute("update catalog_probe set value = 3", [])
        .expect("write from immediate transaction");
    immediate.commit().expect("commit immediate transaction");
    let value: i64 = first
        .query_row("select value from catalog_probe", [], |row| row.get(0))
        .expect("read final value");
    assert_eq!(value, 3);
}
