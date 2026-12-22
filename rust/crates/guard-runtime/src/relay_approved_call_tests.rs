use rusqlite::Connection;
use serde_json::json;

use super::*;

const CALL: &str = "cc11cc11cc11cc11cc11cc11cc11cc11cc11cc11cc11cc11cc11cc11cc11cc11";
const SERVER: &str = "bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22";
const NOW: i64 = 1_800_000_000;
const KEY: &[u8] = &[7; 32];

fn approved(call: &str) -> Approved {
    Approved {
        guard_home: PathBuf::new(),
        call_digest: call.to_owned(),
        server_identity_hash: SERVER.to_owned(),
    }
}

fn store() -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    record_in(&connection, &approved(CALL), NOW, KEY).unwrap();
    connection
}

#[test]
fn one_approval_lets_one_relayed_call_through() {
    let connection = store();
    assert!(claim_in(&connection, CALL, "relay-a", SERVER, NOW + 1, KEY).unwrap());
    // A repeat of the same call from the same relay is not approved again.
    assert!(!claim_in(&connection, CALL, "relay-a", SERVER, NOW + 2, KEY).unwrap());
    // Nor is the identical call from another relay.
    assert!(!claim_in(&connection, CALL, "relay-b", SERVER, NOW + 2, KEY).unwrap());
}

#[test]
fn another_call_server_or_an_expired_row_is_not_approved() {
    let connection = store();
    let other = "dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44";
    assert!(!claim_in(&connection, other, "relay-a", SERVER, NOW + 1, KEY).unwrap());
    assert!(!claim_in(&connection, CALL, "relay-a", other, NOW + 1, KEY).unwrap());
    assert!(!claim_in(
        &connection,
        CALL,
        "relay-a",
        SERVER,
        NOW + HANDOFF_SECONDS,
        KEY
    )
    .unwrap());
}

#[test]
fn a_new_approval_of_the_same_call_is_unclaimed_and_expired_rows_are_dropped() {
    let connection = store();
    assert!(claim_in(&connection, CALL, "relay-a", SERVER, NOW + 1, KEY).unwrap());
    record_in(&connection, &approved(CALL), NOW + 5, KEY).unwrap();
    assert!(claim_in(&connection, CALL, "relay-b", SERVER, NOW + 6, KEY).unwrap());
    let later = NOW + 5 + HANDOFF_SECONDS;
    let other = "ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55";
    record_in(&connection, &approved(other), later, KEY).unwrap();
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
        Some(json!({"approved": false})),
        answer(Some(home.path()), &asked),
        "no resident key, no row"
    );
    seed_resident_key(home.path());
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

#[test]
fn a_row_whose_mac_does_not_verify_is_never_claimed() {
    let connection = store();
    // Another key, as a process without the resident's vault would hold.
    assert!(!claim_in(&connection, CALL, "relay-a", SERVER, NOW + 1, &[9; 32]).unwrap());
    // A row inserted or edited outside the resident.
    let forged = "ff66ff66ff66ff66ff66ff66ff66ff66ff66ff66ff66ff66ff66ff66ff66ff66";
    connection
        .execute(
            "insert into guard_relay_approved_calls \
             (call_digest, server_identity_hash, expires_unix, claimed_by, row_mac) \
             values (?1, ?2, ?3, null, ?4)",
            rusqlite::params![forged, SERVER, NOW + 30, "00".repeat(32)],
        )
        .unwrap();
    assert!(!claim_in(&connection, forged, "relay-a", SERVER, NOW + 1, KEY).unwrap());
    connection
        .execute(
            "update guard_relay_approved_calls set expires_unix = ?1 where call_digest = ?2",
            rusqlite::params![NOW + 50, CALL],
        )
        .unwrap();
    assert!(!claim_in(&connection, CALL, "relay-a", SERVER, NOW + 1, KEY).unwrap());
}

#[test]
fn a_record_writes_all_of_its_row_or_none_of_it() {
    let connection = store();
    let rows = |connection: &Connection| -> i64 {
        connection
            .query_row(
                "select count(*) from guard_relay_approved_calls",
                [],
                |row| row.get(0),
            )
            .unwrap()
    };
    // The insert fails after the expired rows were deleted. One transaction
    // takes the write lock once, so the delete goes back with it.
    connection
        .execute_batch(
            "create trigger refuse before insert on guard_relay_approved_calls \
             begin select raise(abort, 'refused'); end;",
        )
        .unwrap();
    let other = "ff66ff66ff66ff66ff66ff66ff66ff66ff66ff66ff66ff66ff66ff66ff66ff66";
    assert!(record_in(&connection, &approved(other), NOW + HANDOFF_SECONDS, KEY).is_err());
    assert_eq!(1, rows(&connection));
    assert!(connection.is_autocommit());
}

#[test]
fn a_record_joins_a_transaction_its_caller_already_holds() {
    let connection = store();
    let count = |connection: &Connection, digest: &str| -> i64 {
        connection
            .query_row(
                "select count(*) from guard_relay_approved_calls where call_digest = ?1",
                [digest],
                |row| row.get(0),
            )
            .unwrap()
    };
    let kept = "ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55ee55";
    let dropped = "dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44";
    // A relayed browser admission records its approval inside its own
    // immediate transaction; the row must commit with that transaction.
    connection.execute_batch("begin immediate").unwrap();
    record_in(&connection, &approved(kept), NOW, KEY).unwrap();
    assert!(!connection.is_autocommit());
    connection.execute_batch("commit").unwrap();
    assert_eq!(1, count(&connection, kept));
    // And it goes back when the caller rolls its transaction back.
    connection.execute_batch("begin immediate").unwrap();
    record_in(&connection, &approved(dropped), NOW, KEY).unwrap();
    connection.execute_batch("rollback").unwrap();
    assert_eq!(0, count(&connection, dropped));
}
