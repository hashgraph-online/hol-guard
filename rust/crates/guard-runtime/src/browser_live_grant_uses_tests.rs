use std::path::PathBuf;

use rusqlite::{params, Connection};

use super::{forget, start, Use, Uses, CREATE, UNUSED_DAYS};
use crate::browser_routes::GRANT_SOURCE;

const NOW: i64 = 1_900_000_000;
const DAY: i64 = 24 * 60 * 60;

fn store() -> Connection {
    let connection = Connection::open_in_memory().expect("store");
    connection.execute_batch(CREATE).expect("table");
    connection
        .execute_batch(
            "create table policy_decisions (decision_id integer primary key, \
             harness text, artifact_id text, source text)",
        )
        .expect("policy");
    start(&connection, NOW).expect("start");
    connection
}

fn grant(connection: &Connection, selector: &str) {
    connection
        .execute(
            "insert into policy_decisions (harness, artifact_id, source) values ('codex', ?1, ?2)",
            params![selector, GRANT_SOURCE],
        )
        .expect("grant");
}

fn used(connection: &Connection, selector: &str, now: i64) {
    let used = Use {
        guard_home: PathBuf::new(),
        harness: "codex".to_owned(),
        selectors: vec![selector.to_owned()],
    };
    used.write(connection, now).expect("use");
}

fn uses(connection: &Connection) -> Uses {
    Uses::read(connection).expect("uses")
}

#[test]
fn a_grant_ages_from_its_last_use() {
    let store = store();
    grant(&store, "g");
    used(&store, "g", NOW + DAY);
    let uses = uses(&store);
    assert_eq!(uses.last("codex", "g", None), Some(NOW + DAY));
    let days = |now| uses.unused_days("codex", "g", Some(NOW), now);
    assert_eq!(days(NOW + DAY), 0);
    assert_eq!(days(NOW + 31 * DAY - 1), UNUSED_DAYS - 1);
    assert_eq!(days(NOW + 31 * DAY), UNUSED_DAYS);
}

#[test]
fn a_grant_saved_before_uses_were_kept_ages_from_then() {
    let store = store();
    let uses = uses(&store);
    let long_ago = Some(NOW - 90 * DAY);
    assert_eq!(uses.unused_days("codex", "g", long_ago, NOW + DAY), 1);
    let saved_later = Some(NOW + 10 * DAY);
    assert_eq!(
        uses.unused_days("codex", "g", saved_later, NOW + 11 * DAY),
        1
    );
}

#[test]
fn no_grant_is_unused_while_nothing_was_kept() {
    let empty = Connection::open_in_memory().expect("store");
    let uses = uses(&empty);
    assert_eq!(uses.unused_days("codex", "g", Some(0), NOW), 0);
}

#[test]
fn a_second_start_keeps_the_first_time() {
    let store = store();
    start(&store, NOW + 40 * DAY).expect("again");
    assert_eq!(uses(&store).unused_days("codex", "g", None, NOW + DAY), 1);
}

#[test]
fn a_burst_of_uses_is_written_once_a_minute() {
    let store = store();
    grant(&store, "g");
    used(&store, "g", NOW);
    used(&store, "g", NOW + 59);
    assert_eq!(uses(&store).last("codex", "g", None), Some(NOW));
    used(&store, "g", NOW + 60);
    assert_eq!(uses(&store).last("codex", "g", None), Some(NOW + 60));
}

#[test]
fn a_removed_grant_keeps_no_time() {
    let store = store();
    grant(&store, "g");
    grant(&store, "h");
    used(&store, "g", NOW);
    store
        .execute("delete from policy_decisions where artifact_id = 'g'", [])
        .expect("revoke");
    used(&store, "h", NOW);
    assert_eq!(uses(&store).last("codex", "g", None), None);
    assert_eq!(uses(&store).last("codex", "h", None), Some(NOW));
    super::super::prepare(&store).expect("prepare");
    forget(&store, NOW * 1_000).expect("forget");
    assert_eq!(uses(&store).last("codex", "h", None), None);
    assert_eq!(uses(&store).unused_days("codex", "h", None, NOW + DAY), 1);
}

/// A grant removed and saved again for the same thing starts without the older one's time.
#[test]
fn a_grant_saved_again_does_not_take_the_older_ones_time() {
    let store = store();
    grant(&store, "g");
    used(&store, "g", NOW);
    let uses = uses(&store);
    assert_eq!(uses.last("codex", "g", Some(NOW)), Some(NOW));
    assert_eq!(uses.last("codex", "g", Some(NOW + DAY)), None);
    assert_eq!(
        uses.unused_days("codex", "g", Some(NOW + DAY), NOW + 2 * DAY),
        1
    );
}

/// The table and its first row are two writes, so a stop between them leaves a table with no row.
#[test]
fn a_start_that_was_never_noted_is_noted_later() {
    let store = Connection::open_in_memory().expect("store");
    store.execute_batch(CREATE).expect("table");
    assert!(!super::started(&store).expect("started"));
    super::super::prepare(&store).expect("prepare");
    assert!(super::started(&store).expect("started"));
}

/// The recorder may write a use after the user forgot the device it happened on.
#[test]
fn a_use_from_before_the_device_was_forgotten_is_not_kept() {
    use crate::browser_live::history;

    let store = store();
    grant(&store, "g");
    super::super::prepare(&store).expect("prepare");
    let write = |at_ms| {
        let mut used = Use::new("", "codex");
        used.selectors.push("g".to_owned());
        used.write_used_for_test(&store, at_ms);
    };
    let reset = NOW * 1_000 + 500;
    history::forget(&store, reset).expect("history only");
    write(reset - 1);
    assert_eq!(uses(&store).last("codex", "g", None), Some(NOW));

    history::forget(&store, reset).expect("history");
    forget(&store, reset).expect("device");
    write(reset - 1);
    write(reset);
    assert_eq!(uses(&store).last("codex", "g", None), None);
    // Forgetting the history again does not move the device's time.
    history::forget(&store, reset + 60_000).expect("history only");
    write(reset + 1);
    assert_eq!(uses(&store).last("codex", "g", None), Some(NOW));
}
