use rusqlite::Connection;

use super::first_secret_on_site;
use guard_contracts::BrowserSecretKindV1::{Password, Payment};

const SITE: &str = "https://shop.example.test";

fn store(rows: &[(&str, &str, Option<&str>, &str)]) -> Connection {
    let store = Connection::open_in_memory().expect("store");
    store
        .execute_batch(
            "CREATE TABLE approval_requests (
                request_id TEXT, status TEXT, resolution_action TEXT, browser_intent_json TEXT
            )",
        )
        .expect("table");
    for row in rows {
        store
            .execute(
                "INSERT INTO approval_requests VALUES (?1, ?2, ?3, ?4)",
                (row.0, row.1, row.2, row.3),
            )
            .expect("row");
    }
    store
}

fn typed(kind: &str, origin: &str) -> String {
    serde_json::json!({"secret_kind": kind, "target_origin": origin}).to_string()
}

#[test]
fn only_an_earlier_yes_for_this_kind_on_this_site_ends_the_first_time() {
    let here = typed("password", SITE);
    let elsewhere = typed("password", "https://docs.example.test");
    let first = store(&[
        ("refused", "resolved", Some("block"), &here),
        ("waiting", "pending", None, &here),
        ("elsewhere", "resolved", Some("allow"), &elsewhere),
        ("unreadable", "resolved", Some("allow"), "{"),
        ("this", "resolved", Some("allow"), &here),
    ]);
    assert!(first_secret_on_site(&first, "this", Password, SITE));

    let again = store(&[
        ("earlier", "resolved", Some("allow"), &here),
        ("this", "pending", None, &here),
    ]);
    assert!(!first_secret_on_site(&again, "this", Password, SITE));
    assert!(first_secret_on_site(&again, "this", Payment, SITE));
}

#[test]
fn a_store_that_cannot_answer_names_no_first_time() {
    let empty = Connection::open_in_memory().expect("store");
    assert!(!first_secret_on_site(&empty, "this", Password, SITE));
}

#[test]
fn an_old_yes_counts_however_many_requests_came_after_it() {
    let here = typed("password", SITE);
    let store = store(&[("earlier", "resolved", Some("allow"), &here)]);
    let rows = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1500)
        INSERT INTO approval_requests SELECT 'later-' || i, 'resolved', 'allow', '{}' FROM n";
    store.execute_batch(rows).expect("later requests");
    assert!(!first_secret_on_site(&store, "this", Password, SITE));
}
