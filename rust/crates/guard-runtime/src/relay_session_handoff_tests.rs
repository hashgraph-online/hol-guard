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

const OTHER: &str = "dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44dd44";

fn handoff(call: &str, session: &str) -> Handoff {
    Handoff {
        guard_home: PathBuf::new(),
        call_digest: call.to_owned(),
        session_ref_digest: session.to_owned(),
        server_identity_hash: SERVER.to_owned(),
    }
}

fn claim(connection: &mut Connection, call: &str, relay: &str, now: i64) -> Option<String> {
    claim_in(connection, call, relay, SERVER, now).unwrap()
}

#[test]
fn a_handoff_is_read_until_it_expires() {
    let connection = Connection::open_in_memory().unwrap();
    connection.execute_batch(CREATE).unwrap();
    assert_eq!(None, handed_session(&connection, "call", 100));
    record_in(&connection, &handoff("call", SESSION), 100).unwrap();
    let read = |now| handed_session(&connection, "call", now);
    assert_eq!(Some(SESSION), read(100).as_deref());
    assert_eq!(Some(SESSION), read(100 + HANDOFF_SECONDS - 1).as_deref());
    assert_eq!(None, read(100 + HANDOFF_SECONDS));
    assert_eq!(None, handed_session(&connection, "other", 100));
}

#[test]
fn recording_drops_expired_rows_and_refreshes_a_call() {
    let connection = Connection::open_in_memory().unwrap();
    record_in(&connection, &handoff("old", SESSION), 100).unwrap();
    record_in(&connection, &handoff("call", SESSION), 100).unwrap();
    let later = 100 + HANDOFF_SECONDS;
    record_in(&connection, &handoff("call", SESSION), later).unwrap();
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
    let mut connection = Connection::open_in_memory().unwrap();
    record_in(&connection, &handoff("call", "not-a-digest"), 100).unwrap();
    assert_eq!(None, handed_session(&connection, "call", 100));
    assert_eq!(None, claim(&mut connection, "call", "relay-a", 100));
}

#[test]
fn the_first_relay_claims_a_row_and_no_other_relay_reads_it() {
    let mut connection = Connection::open_in_memory().unwrap();
    record_in(&connection, &handoff("call", SESSION), 100).unwrap();
    assert_eq!(
        Some(SESSION),
        claim(&mut connection, "call", "relay-a", 100).as_deref()
    );
    // The same relay asks again in a later round of the same decision.
    assert_eq!(
        Some(SESSION),
        claim(&mut connection, "call", "relay-a", 101).as_deref()
    );
    assert_eq!(None, claim(&mut connection, "call", "relay-b", 101));
    assert_eq!(None, claim(&mut connection, "missing", "relay-a", 101));
    let expired = 100 + HANDOFF_SECONDS;
    assert_eq!(None, claim(&mut connection, "call", "relay-a", expired));
}

#[test]
fn a_row_for_another_server_is_not_claimed() {
    let mut connection = Connection::open_in_memory().unwrap();
    record_in(&connection, &handoff("call", SESSION), 100).unwrap();
    let other_server = claim_in(&mut connection, "call", "relay-a", OTHER, 100).unwrap();
    assert_eq!(None, other_server);
    assert_eq!(
        Some(SESSION),
        claim(&mut connection, "call", "relay-a", 100).as_deref()
    );
}

#[test]
fn a_paired_relay_serves_one_session_and_a_session_one_relay() {
    let mut connection = Connection::open_in_memory().unwrap();
    record_in(&connection, &handoff("first", SESSION), 100).unwrap();
    assert!(claim(&mut connection, "first", "relay-a", 100).is_some());
    // Relay A is paired with SESSION, so another session's handoff is not its to read.
    record_in(&connection, &handoff("second", OTHER), 110).unwrap();
    assert_eq!(None, claim(&mut connection, "second", "relay-a", 110));
    // SESSION's calls to this server go to relay A, so relay B cannot take a later row.
    record_in(&connection, &handoff("third", SESSION), 120).unwrap();
    assert_eq!(None, claim(&mut connection, "third", "relay-b", 120));
    assert!(claim(&mut connection, "third", "relay-a", 120).is_some());
    // The other session still pairs with its own relay.
    assert_eq!(
        Some(OTHER),
        claim(&mut connection, "second", "relay-b", 120).as_deref()
    );
    // A pairing lapses after PAIR_SECONDS.
    let later = 100 + PAIR_SECONDS + 60;
    record_in(&connection, &handoff("fourth", SESSION), later).unwrap();
    assert!(claim(&mut connection, "fourth", "relay-c", later).is_some());
}

#[test]
fn two_sessions_with_the_same_call_keep_their_own_rows() {
    let mut connection = Connection::open_in_memory().unwrap();
    record_in(&connection, &handoff("first", SESSION), 100).unwrap();
    assert!(claim(&mut connection, "first", "relay-a", 100).is_some());
    // Both sessions make the same call within the minute; neither row replaces the other.
    record_in(&connection, &handoff("call", SESSION), 110).unwrap();
    record_in(&connection, &handoff("call", OTHER), 111).unwrap();
    assert_eq!(None, handed_session(&connection, "call", 111));
    // A relay not yet paired cannot tell which row is its own, so it takes none.
    assert_eq!(None, claim(&mut connection, "call", "relay-b", 112));
    // The paired relay takes only its own session's row, and the other row stays unclaimed.
    assert_eq!(
        Some(SESSION),
        claim(&mut connection, "call", "relay-a", 112).as_deref()
    );
    assert_eq!(
        Some(OTHER),
        claim(&mut connection, "call", "relay-b", 113).as_deref()
    );
}

#[test]
fn answer_claims_from_the_store_and_ignores_other_needs() {
    let home = tempfile::tempdir().unwrap();
    let ask = |relay: &str| answer(Some(home.path()), &need("call", relay, SERVER));
    let nothing = Some(json!({"session_ref_digest": null}));
    // No store yet: the answer never creates one.
    assert_eq!(nothing, ask("relay-a"));
    assert!(!home.path().join(STORE_FILE_NAME).exists());
    Handoff {
        guard_home: home.path().to_path_buf(),
        ..handoff("call", SESSION)
    }
    .record();
    assert_eq!(Some(json!({"session_ref_digest": SESSION})), ask("relay-a"));
    assert_eq!(nothing, ask("relay-b"));
    assert_eq!(nothing, answer(None, &need("call", "relay-a", SERVER)));
    assert_eq!(
        nothing,
        answer(Some(home.path()), &need("call", "", SERVER))
    );
    assert_eq!(None, answer(Some(home.path()), &json!({"kind": "other"})));
    assert!(is_need(&need("call", "relay-a", SERVER)));
    assert!(!is_need(&json!({"kind": "browser_driver_scope"})));
}

#[test]
fn a_pairing_for_one_server_survives_a_claim_for_another() {
    let mut connection = Connection::open_in_memory().unwrap();
    record_in(&connection, &handoff("first", SESSION), 100).unwrap();
    assert!(claim(&mut connection, "first", "relay-a", 100).is_some());
    // Relay A claims SESSION's row for another server too.
    record_in(
        &connection,
        &Handoff {
            server_identity_hash: OTHER.to_owned(),
            ..handoff("other-server", SESSION)
        },
        110,
    )
    .unwrap();
    assert!(
        claim_in(&mut connection, "other-server", "relay-a", OTHER, 110)
            .unwrap()
            .is_some()
    );
    // SESSION's calls to SERVER still go to relay A only.
    record_in(&connection, &handoff("second", SESSION), 120).unwrap();
    assert_eq!(None, claim(&mut connection, "second", "relay-b", 120));
    assert!(claim(&mut connection, "second", "relay-a", 120).is_some());
}

#[test]
fn asking_again_reads_the_claim_without_a_write() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("store.db");
    let mut connection = Connection::open(&path).unwrap();
    record_in(&connection, &handoff("call", SESSION), 100).unwrap();
    assert!(claim(&mut connection, "call", "relay-a", 100).is_some());
    // Another connection holds the write lock, as an approval claim does during revalidation.
    let holder = Connection::open(&path).unwrap();
    holder.execute_batch("begin immediate").unwrap();
    let mut asker = Connection::open(&path).unwrap();
    let started = std::time::Instant::now();
    assert_eq!(
        Some(SESSION),
        claim(&mut asker, "call", "relay-a", 101).as_deref()
    );
    assert!(started.elapsed() < BUSY_TIMEOUT);
    holder.execute_batch("rollback").unwrap();
}

#[test]
fn a_session_is_paired_only_once_a_relay_claimed_its_call() {
    let home = tempfile::tempdir().unwrap();
    let store = home.path().join(STORE_FILE_NAME);
    assert!(!paired(home.path(), SESSION, SERVER));
    let connection = Connection::open(&store).unwrap();
    assert!(!paired(home.path(), SESSION, SERVER));
    // A call no hook recorded pairs nothing, and neither does the hook's row on its own.
    pair_allowed(home.path(), "call", "relay-a", SERVER);
    record_in(&connection, &handoff("call", SESSION), now_unix()).unwrap();
    pair_allowed(home.path(), "another call", "relay-a", SERVER);
    assert!(!paired(home.path(), SESSION, SERVER));

    pair_allowed(home.path(), "call", "relay-a", SERVER);
    assert!(paired(home.path(), SESSION, SERVER));
    assert!(!paired(home.path(), OTHER, SERVER));
    assert!(!paired(home.path(), SESSION, OTHER));
    let now = now_unix();
    assert!(!paired_in(
        &connection,
        SESSION,
        SERVER,
        now + PAIR_SECONDS + 1
    ));
}

#[test]
fn a_relay_does_not_pair_when_two_sessions_recorded_the_same_call() {
    let home = tempfile::tempdir().unwrap();
    let connection = Connection::open(home.path().join(STORE_FILE_NAME)).unwrap();
    for session in [SESSION, OTHER] {
        record_in(&connection, &handoff("call", session), now_unix()).unwrap();
    }
    pair_allowed(home.path(), "call", "relay-a", SERVER);
    assert!(!paired(home.path(), SESSION, SERVER));
    assert!(!paired(home.path(), OTHER, SERVER));
}

#[test]
fn a_harness_session_another_live_relay_serves_is_not_served_alone() {
    let connection = Connection::open_in_memory().unwrap();
    assert!(served_alone(&connection, "relay-a").unwrap().is_empty());
    connection
        .execute_batch(
            "create table guard_relay_session_pairs (relay_session text not null,
               session_ref_digest text not null, server_identity_hash text not null,
               expires_unix integer not null)",
        )
        .unwrap();
    let live = now_unix() + 60;
    for (relay, hook, expires) in [
        ("relay-a", "own", live),
        ("relay-a", "shared", live),
        ("relay-b", "shared", live),
        ("relay-a", "left", live),
        ("relay-c", "left", 1),
    ] {
        connection
            .execute(
                "insert into guard_relay_session_pairs values (?1, ?2, 'server', ?3)",
                rusqlite::params![relay, hook, expires],
            )
            .unwrap();
    }
    let mut alone = served_alone(&connection, "relay-a").unwrap();
    alone.sort();
    assert_eq!(alone, ["left", "own"]);
}

#[test]
fn a_handoff_outlasts_a_moment_of_upkeep_and_gives_up_on_a_long_one() {
    let home = tempfile::tempdir().unwrap();
    let connection = Connection::open(home.path().join(STORE_FILE_NAME)).unwrap();
    let handoff = |call: &str| Handoff {
        guard_home: home.path().to_owned(),
        ..handoff(call, SESSION)
    };
    let paired_after = |call: &str| {
        pair_allowed(home.path(), call, "relay-a", SERVER);
        paired(home.path(), SESSION, SERVER)
    };
    drop(hold_storage_gate(home.path(), Duration::ZERO).unwrap());
    let upkeep = || crate::hook_evidence_store_gate::try_exclusive_storage_gate(home.path());

    let held = upkeep().unwrap();
    handoff("held").record();
    drop(held);
    assert!(!paired_after("held"));

    // Upkeep holds the gate when each handoff starts, so one that did not
    // wait would fail every time. A busy machine may let go too late once.
    let outlasted = (0..20).any(|attempt| {
        let call = format!("brief-{attempt}");
        let held = upkeep().unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(GATE_WAIT / 4);
            drop(held);
        });
        handoff(&call).record();
        release.join().unwrap();
        paired_after(&call)
    });
    assert!(outlasted);
    drop(connection);
}
