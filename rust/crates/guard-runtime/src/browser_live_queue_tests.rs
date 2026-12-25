use std::path::Path;
use std::sync::mpsc::sync_channel;
use std::time::Duration;

use rusqlite::Connection;

use super::super::call::{Record, HOOK_ROUTE};
use super::super::routes::{answered, Answer};
use super::super::{history, now_ms, open};
use super::{next_wait, run, LONGEST_WAIT, PAUSE};
use crate::local_store_read::STORE_FILE_NAME;

fn home() -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    Connection::open(home.path().join(STORE_FILE_NAME)).unwrap();
    drop(open(home.path()).unwrap());
    home
}

fn count(home: &Path, session: &str) -> Record {
    Record::Answered(Answer::of_hook_for_test(home, HOOK_ROUTE, session))
}

/// How many transactions changed the store so far: the change counter of the file's header.
fn changes(home: &Path) -> u32 {
    let bytes = std::fs::read(home.join(STORE_FILE_NAME)).unwrap();
    u32::from_be_bytes(bytes[24..28].try_into().unwrap())
}

fn total(home: &Path) -> i64 {
    let store = open(home).unwrap();
    let rows = answered(&store.connection).unwrap();
    rows.iter().map(|row| row.answered).sum()
}

fn record(records: Vec<(Record, i64)>) {
    let (sender, waiting) = sync_channel(records.len());
    for record in records {
        sender.try_send(record).ok().unwrap();
    }
    drop(sender);
    run(&waiting);
}

/// A write per call made the next browser call wait for it.
#[test]
fn calls_that_follow_closely_are_counted_in_one_write() {
    let home = home();
    let before = changes(home.path());
    let calls = (0..40).map(|_| (count(home.path(), "task"), now_ms()));
    record(calls.collect());
    assert_eq!(changes(home.path()) - before, 1);
    assert_eq!(total(home.path()), 40);
}

#[test]
fn each_guard_home_keeps_its_own_counts() {
    let (first, second) = (home(), home());
    record(vec![
        (count(first.path(), "task"), now_ms()),
        (count(second.path(), "task"), now_ms()),
        (count(first.path(), "other"), now_ms()),
    ]);
    assert_eq!((total(first.path()), total(second.path())), (2, 1));
}

/// Each count keeps the time of its own call, so waiting does not bring back what was forgotten.
#[test]
fn a_count_that_waited_is_held_to_the_time_of_its_call() {
    let home = home();
    let store = open(home.path()).unwrap();
    let forgotten = now_ms();
    history::forget(&store.connection, forgotten).unwrap();
    drop(store);
    record(vec![
        (count(home.path(), "before"), forgotten - 1_000),
        (count(home.path(), "after"), forgotten + 1_000),
    ]);
    let store = open(home.path()).unwrap();
    let mut statement = store
        .connection
        .prepare("select session_key from browser_route_answers order by session_key")
        .unwrap();
    let rows = statement.query_map([], |row| row.get::<_, String>(0));
    let sessions: Vec<_> = rows.unwrap().map(Result::unwrap).collect();
    assert_eq!(sessions, ["", "after"]);
}

/// Whoever waits for the recorder finds the counts that came first in the store.
#[test]
fn waiting_counts_are_written_before_the_wait_ends() {
    let home = home();
    let (sender, waiting) = sync_channel(4);
    let (done, written) = sync_channel(1);
    let recorder = std::thread::spawn(move || run(&waiting));
    sender
        .send((count(home.path(), "task"), now_ms()))
        .ok()
        .unwrap();
    sender.send((Record::Barrier(done), 0)).ok().unwrap();
    written.recv().unwrap();
    assert_eq!(total(home.path()), 1);
    drop(sender);
    recorder.join().unwrap();
}

#[test]
fn a_count_never_waits_past_the_longest_wait() {
    assert_eq!(next_wait(Duration::ZERO), PAUSE);
    let left = Duration::from_millis(10);
    assert_eq!(next_wait(LONGEST_WAIT - left), left);
    assert_eq!(next_wait(LONGEST_WAIT + left), Duration::ZERO);
}
