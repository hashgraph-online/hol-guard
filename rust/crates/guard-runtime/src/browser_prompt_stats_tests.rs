use rusqlite::Connection;
use serde_json::{json, Map, Value};

use super::{key, record_answer, record_raised, site_digest};
use crate::guard_store_approval_resolve::set_resolution;
use crate::guard_store_approval_sweep::resolve_ids;

const ORIGIN: &str = "https://shop-a.example.test";
const PATH: &str = "/orders/481516";
const ARGUMENT: &str = "deliver-to-synthetic-person";
const DRIVER: &str = "a3f1c2d4e5b6a7980a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7";

fn intent(origin: &str) -> Map<String, Value> {
    json!({
        "intent": "browser.navigate",
        "operation": "navigate",
        "target_origin": origin,
        "target_path_prefix": PATH,
        "driver_identity_hash": DRIVER,
        "exact_arguments_hash": "f".repeat(64),
        "input": {"preview_class": ARGUMENT},
    })
    .as_object()
    .cloned()
    .expect("intent object")
}

fn store() -> Connection {
    let connection = Connection::open_in_memory().expect("store");
    connection
        .execute_batch(
            "create table approval_requests (request_id text primary key, status text, \
             resolution_action text, resolution_scope text, reason text, resolved_at text, \
             browser_intent_json text)",
        )
        .expect("approval table");
    connection
}

fn file(connection: &Connection, request_id: &str, intent: Option<&Map<String, Value>>) {
    let text = intent.map(|intent| Value::Object(intent.clone()).to_string());
    connection
        .execute(
            "insert into approval_requests (request_id, status, browser_intent_json) \
             values (?1, 'pending', ?2)",
            rusqlite::params![request_id, text],
        )
        .expect("approval row");
    record_raised(connection, intent);
}

fn resolve(connection: &Connection, request_id: &str, action: &str) {
    set_resolution(
        connection,
        request_id,
        [
            json!(action),
            json!("once"),
            Value::Null,
            json!("2026-11-29T00:00:00Z"),
        ],
        false,
    )
    .expect("resolution");
}

fn counts(connection: &Connection) -> Vec<(String, String, String, i64, i64, i64)> {
    let mut statement = connection
        .prepare(
            "select site_digest, driver_digest, intent, raised, allowed, denied \
             from browser_prompt_stats order by site_digest, intent",
        )
        .expect("stats query");
    statement
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        })
        .expect("stats rows")
        .collect::<Result<_, _>>()
        .expect("stats")
}

#[test]
fn counts_raised_and_answered_reviews_per_site_driver_and_intent() {
    let connection = store();
    let shop = intent(ORIGIN);
    file(&connection, "r-1", Some(&shop));
    file(&connection, "r-2", Some(&shop));
    file(
        &connection,
        "r-3",
        Some(&intent("https://docs-b.example.test")),
    );
    resolve(&connection, "r-1", "allow");
    resolve(&connection, "r-2", "block");

    let rows = counts(&connection);
    let shop_row = rows
        .iter()
        .find(|row| Some(&row.0) == site_digest(ORIGIN).as_ref())
        .expect("shop row");
    assert_eq!(shop_row.1, DRIVER);
    assert_eq!(shop_row.2, "browser.navigate");
    assert_eq!((shop_row.3, shop_row.4, shop_row.5), (2, 1, 1));
    assert_eq!(rows.len(), 2);
}

#[test]
fn a_row_that_is_no_longer_pending_is_not_counted_again() {
    let connection = store();
    file(&connection, "r-1", Some(&intent(ORIGIN)));
    resolve(&connection, "r-1", "allow");
    resolve(&connection, "r-1", "allow");
    record_answer(&connection, "r-1", &json!("allow"));
    assert_eq!(counts(&connection)[0].4, 1);
}

#[test]
fn a_sweep_or_duplicate_resolution_counts_each_answer_once() {
    let connection = store();
    let shop = intent(ORIGIN);
    for id in ["r-1", "r-2", "r-3"] {
        file(&connection, id, Some(&shop));
    }
    let resolution = |action: &str| {
        [
            json!(action),
            json!("site"),
            Value::Null,
            json!("2026-11-29T00:00:00Z"),
        ]
    };
    resolve_ids(
        &connection,
        &["r-1".to_owned(), "r-2".to_owned()],
        &resolution("allow"),
    )
    .expect("sweep allow");
    resolve_ids(
        &connection,
        &["r-2".to_owned(), "r-3".to_owned()],
        &resolution("block"),
    )
    .expect("sweep block");

    let row = &counts(&connection)[0];
    assert_eq!((row.3, row.4, row.5), (3, 2, 1));
}

#[test]
fn a_review_without_a_browser_intent_counts_nothing() {
    let connection = store();
    file(&connection, "r-1", None);
    resolve(&connection, "r-1", "allow");
    let exists: i64 = connection
        .query_row(
            "select count(*) from sqlite_master where name = 'browser_prompt_stats'",
            [],
            |row| row.get(0),
        )
        .expect("schema");
    assert_eq!(exists, 0);
}

#[test]
fn no_row_holds_an_address_path_or_argument_text() {
    let connection = store();
    let mut hostile = intent(ORIGIN);
    hostile.insert(
        "intent".to_owned(),
        json!("https://shop-a.example.test/orders"),
    );
    hostile.insert("driver_identity_hash".to_owned(), json!(ARGUMENT));
    file(&connection, "r-1", Some(&intent(ORIGIN)));
    file(&connection, "r-2", Some(&hostile));
    resolve(&connection, "r-1", "allow");
    resolve(&connection, "r-2", "allow");

    let mut statement = connection
        .prepare("select * from browser_prompt_stats")
        .expect("dump");
    let columns = statement.column_count();
    let cells: Vec<String> = statement
        .query_map([], |row| {
            (0..columns)
                .map(|index| {
                    row.get::<_, rusqlite::types::Value>(index)
                        .map(|value| format!("{value:?}"))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .expect("cells")
        .collect::<Result<Vec<_>, _>>()
        .expect("rows")
        .concat();
    let dump = cells.join("|").to_ascii_lowercase();
    for leaked in [
        "example.test",
        "shop-a",
        "orders",
        "481516",
        "synthetic-person",
        "https",
    ] {
        assert!(!dump.contains(leaked), "stats row leaked {leaked}");
    }
    assert!(dump.contains("unclassified"));
}

#[test]
fn the_key_is_digests_and_catalog_codes_only() {
    let filed = key(&intent(ORIGIN));
    assert_eq!(filed.site_digest.len(), 64);
    assert_eq!(
        Some(filed.site_digest.clone()),
        site_digest(&format!(" {ORIGIN} "))
    );
    assert_ne!(
        Some(filed.site_digest),
        site_digest("https://docs-b.example.test")
    );
    assert_eq!(site_digest("https://shop-a.example.test/a b"), None);
    assert_eq!(site_digest("   "), None);

    let grant =
        crate::browser_site_grant::site_scope(&Value::Object(intent(ORIGIN))).expect("site scope");
    assert_eq!(Some(grant.origin_digest), site_digest(ORIGIN));

    let mut bare = Map::new();
    bare.insert(
        "mcp_server_identity_hash".to_owned(),
        json!(DRIVER.to_ascii_uppercase()),
    );
    let bare = key(&bare);
    assert_eq!(bare.site_digest, "none");
    assert_eq!(bare.driver_digest, DRIVER);
    assert_eq!(bare.intent, "unclassified");
}

#[test]
fn a_store_without_the_intent_column_still_resolves() {
    let connection = Connection::open_in_memory().expect("store");
    connection
        .execute_batch(
            "create table approval_requests (request_id text primary key, status text, \
             resolution_action text, resolution_scope text, reason text, resolved_at text); \
             insert into approval_requests (request_id, status) values ('r-1', 'pending');",
        )
        .expect("legacy table");
    resolve(&connection, "r-1", "allow");
    let status: String = connection
        .query_row("select status from approval_requests", [], |row| row.get(0))
        .expect("status");
    assert_eq!(status, "resolved");
}
