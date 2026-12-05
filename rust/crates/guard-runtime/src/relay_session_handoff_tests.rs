use rusqlite::Connection;
use serde_json::{json, Map, Value};

use super::*;

const SESSION: &str = "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11";
const SERVER: &str = "bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22";

fn arguments(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap()
}

#[test]
fn call_digest_names_the_exact_call() {
    let one = arguments(json!({"url": "https://shop.example.test/", "intent": "open"}));
    let reordered = arguments(json!({"intent": "open", "url": "https://shop.example.test/"}));
    let other = arguments(json!({"url": "https://other.example.test/", "intent": "open"}));
    let digest = call_digest("codex", SERVER, "browser_navigate", &one).unwrap();
    assert_eq!(
        Some(digest.as_str()),
        call_digest("codex", SERVER, "browser_navigate", &reordered).as_deref()
    );
    for different in [
        call_digest("codex", SERVER, "browser_navigate", &other),
        call_digest("cursor", SERVER, "browser_navigate", &one),
        call_digest("codex", SERVER, "browser_click", &one),
        call_digest("codex", "cc33", "browser_navigate", &one),
    ] {
        assert_ne!(Some(digest.clone()), different);
    }
    assert_eq!(None, call_digest("", SERVER, "browser_navigate", &one));
    assert_eq!(None, call_digest("codex", " ", "browser_navigate", &one));
    assert_eq!(None, call_digest("codex", SERVER, "", &one));
}

#[test]
fn a_handoff_is_read_until_it_expires() {
    let connection = Connection::open_in_memory().unwrap();
    assert_eq!(None, handed_session(&connection, "call", 100));
    record_in(&connection, "call", SESSION, 100).unwrap();
    assert_eq!(
        Some(SESSION),
        handed_session(&connection, "call", 100).as_deref()
    );
    assert_eq!(
        Some(SESSION),
        handed_session(&connection, "call", 100 + HANDOFF_SECONDS - 1).as_deref()
    );
    assert_eq!(
        None,
        handed_session(&connection, "call", 100 + HANDOFF_SECONDS)
    );
    assert_eq!(None, handed_session(&connection, "other", 100));
}

#[test]
fn recording_drops_expired_rows_and_refreshes_a_call() {
    let connection = Connection::open_in_memory().unwrap();
    record_in(&connection, "old", SESSION, 100).unwrap();
    record_in(&connection, "call", SESSION, 100).unwrap();
    let later = 100 + HANDOFF_SECONDS;
    record_in(&connection, "call", SESSION, later).unwrap();
    let rows: i64 = connection
        .query_row(
            "select count(*) from guard_relay_session_handoffs",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(1, rows);
    assert_eq!(
        Some(SESSION),
        handed_session(&connection, "call", later).as_deref()
    );
}

#[test]
fn a_row_that_names_no_digest_hands_over_nothing() {
    let connection = Connection::open_in_memory().unwrap();
    record_in(&connection, "call", "not-a-digest", 100).unwrap();
    assert_eq!(None, handed_session(&connection, "call", 100));
}

#[test]
fn answer_reads_the_store_and_ignores_other_needs() {
    let home = tempfile::tempdir().unwrap();
    let connection = Connection::open(home.path().join(STORE_FILE_NAME)).unwrap();
    let handoff = Handoff {
        guard_home: home.path().to_path_buf(),
        call_digest: "call".to_owned(),
        session_ref_digest: SESSION.to_owned(),
    };
    assert_eq!(
        Some(json!({"session_ref_digest": null})),
        answer(Some(&connection), None, &need("call"))
    );
    handoff.record();
    assert_eq!(
        Some(json!({"session_ref_digest": SESSION})),
        answer(Some(&connection), None, &need("call"))
    );
    assert_eq!(
        Some(json!({"session_ref_digest": SESSION})),
        answer(None, Some(home.path()), &need("call"))
    );
    assert_eq!(
        Some(json!({"session_ref_digest": null})),
        answer(None, None, &need("call"))
    );
    assert_eq!(
        None,
        answer(Some(&connection), None, &json!({"kind": "other"}))
    );
    assert!(is_need(&need("call")));
    assert!(!is_need(&json!({"kind": "browser_driver_scope"})));
}
