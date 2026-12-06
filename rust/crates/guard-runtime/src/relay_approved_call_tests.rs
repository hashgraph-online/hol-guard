use rusqlite::Connection;
use serde_json::json;

use super::*;

const CALL: &str = "cc11cc11cc11cc11cc11cc11cc11cc11cc11cc11cc11cc11cc11cc11cc11cc11";
const SERVER: &str = "bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22";
const NOW: i64 = 1_800_000_000;

fn approved(call: &str) -> Approved {
    Approved {
        guard_home: PathBuf::new(),
        call_digest: call.to_owned(),
        server_identity_hash: SERVER.to_owned(),
    }
}

fn store() -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    record_in(&connection, &approved(CALL), NOW).unwrap();
    connection
}

#[test]
fn the_first_relay_claims_the_approved_call_and_keeps_it() {
    let connection = store();
    assert!(claim_in(&connection, CALL, "relay-a", SERVER, NOW + 1).unwrap());
    // Every later round of the same relay's decision reads the same answer.
    assert!(claim_in(&connection, CALL, "relay-a", SERVER, NOW + 2).unwrap());
    // Another relay that sends the identical call gets nothing.
    assert!(!claim_in(&connection, CALL, "relay-b", SERVER, NOW + 2).unwrap());
}

#[test]
fn another_call_server_or_an_expired_row_is_not_approved() {
    let connection = store();
    let other = "dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44";
    assert!(!claim_in(&connection, other, "relay-a", SERVER, NOW + 1).unwrap());
    assert!(!claim_in(&connection, CALL, "relay-a", other, NOW + 1).unwrap());
    assert!(!claim_in(&connection, CALL, "relay-a", SERVER, NOW + HANDOFF_SECONDS).unwrap());
}

#[test]
fn a_new_approval_of_the_same_call_is_unclaimed_and_expired_rows_are_dropped() {
    let connection = store();
    assert!(claim_in(&connection, CALL, "relay-a", SERVER, NOW + 1).unwrap());
    record_in(&connection, &approved(CALL), NOW + 5).unwrap();
    assert!(claim_in(&connection, CALL, "relay-b", SERVER, NOW + 6).unwrap());
    let later = NOW + 5 + HANDOFF_SECONDS;
    let other = "ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55";
    record_in(&connection, &approved(other), later).unwrap();
    let rows: i64 = connection
        .query_row(
            "select count(*) from guard_relay_approved_calls",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(1, rows);
}

#[test]
fn the_resident_answers_only_its_own_need_and_never_creates_a_store() {
    let home = tempfile::tempdir().unwrap();
    let asked = need(CALL, "relay-a", SERVER);
    assert!(is_need(&asked));
    assert_eq!(
        None,
        answer(Some(home.path()), &json!({"kind": "policy_lookup"}))
    );
    assert_eq!(
        Some(json!({"approved": false})),
        answer(Some(home.path()), &asked)
    );
    assert!(!home.path().join(STORE_FILE_NAME).exists());
    assert_eq!(Some(json!({"approved": false})), answer(None, &asked));
    let mut row = approved(CALL);
    row.guard_home = home.path().to_path_buf();
    row.record();
    assert_eq!(
        Some(json!({"approved": true})),
        answer(Some(home.path()), &asked)
    );
    assert_eq!(
        Some(json!({"approved": false})),
        answer(Some(home.path()), &need(CALL, "relay-b", SERVER))
    );
    assert_eq!(
        Some(json!({"approved": false})),
        answer(
            Some(home.path()),
            &json!({"kind": NEED_KIND, "call_digest": CALL})
        )
    );
}
