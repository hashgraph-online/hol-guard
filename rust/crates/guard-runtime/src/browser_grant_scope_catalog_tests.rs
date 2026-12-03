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
        record_catalog(home.path(), "playwright", SERVER_IDENTITY, &tools),
        2
    );
    assert_eq!(
        answer(Some(&snapshot), None, &asked),
        Some(json!({ "driver_identity_hash": seeded }))
    );
    // A catalog that changes a recorded schema ends the driver's grants.
    let changed = [json!({"name": "browser_press_key", "inputSchema": {"type": "object"}})];
    assert_eq!(
        record_catalog(home.path(), "playwright", SERVER_IDENTITY, &changed),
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
        record_catalog(home.path(), "playwright", SERVER_IDENTITY, &tools),
        2
    );
    // Another writer holds the store, as a decision filing its first call
    // does. A session reporting the same catalog only reads, so it is not
    // held up and still answers every tool covered.
    let writer = open(home.path()).expect("writer");
    writer.execute_batch("begin immediate").expect("write lock");
    assert_eq!(
        record_catalog(home.path(), "playwright", SERVER_IDENTITY, &tools),
        2
    );
    // A changed schema has to write, so it waits for the writer and records
    // nothing while the lock is held.
    let changed = [json!({"name": "browser_press_key", "inputSchema": {"type": "string"}})];
    assert_eq!(
        record_catalog(home.path(), "playwright", SERVER_IDENTITY, &changed),
        0
    );
    writer.execute_batch("rollback").expect("release");
    assert_eq!(
        record_catalog(home.path(), "playwright", SERVER_IDENTITY, &changed),
        1
    );
}

#[test]
fn a_catalog_no_profile_maps_opens_no_store() {
    let home = tempfile::tempdir().expect("home");
    let tools = [json!({"name": "read_file", "inputSchema": {"type": "object"}})];
    assert_eq!(
        record_catalog(home.path(), "filesystem", SERVER_IDENTITY, &tools),
        0
    );
    assert!(!home.path().join(STORE_FILE_NAME).exists());
}
