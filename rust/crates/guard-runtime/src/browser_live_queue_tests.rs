use std::path::Path;
use std::sync::mpsc::sync_channel;
use std::time::{Duration, Instant};

use rusqlite::Connection;

use super::super::call::{Record, HOOK_ROUTE};
use super::super::routes::{answered, Answer};
use super::super::{history, now_ms, open};
use super::{called, next_wait, run, write_all, write_counts, Waiting, LONGEST_WAIT, PAUSE};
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
    let now = Instant::now();
    assert_eq!(next_wait(now + LONGEST_WAIT), PAUSE);
    assert!(next_wait(now + Duration::from_millis(10)) <= Duration::from_millis(10));
    assert_eq!(next_wait(now), Duration::ZERO);
}

/// Calls that keep coming cannot hold back a count that waited long enough.
#[test]
fn a_call_after_the_longest_wait_ends_it() {
    let home = home();
    let before = changes(home.path());
    let (late, new) = (now_ms() - 60_000, now_ms() + 60_000);
    let calls = [late, late, new, new].map(|at_ms| (count(home.path(), "task"), at_ms));
    record(calls.into());
    assert_eq!(changes(home.path()) - before, 2);
    assert_eq!(total(home.path()), 4);
}

/// A recorder that was busy does not start the wait anew.
#[test]
fn the_wait_starts_at_the_call() {
    let waited = |ago: i64| called(now_ms() - ago).elapsed();
    assert!(waited(1_500) >= Duration::from_millis(1_400));
    assert!(waited(60_000) >= LONGEST_WAIT);
    assert!(waited(60_000) < Duration::from_secs(30));
    assert!(waited(-60_000) < Duration::from_secs(30));
}

/// Counts that all waited behind a slow write still go into one write.
#[test]
fn counts_that_waited_too_long_are_written_together() {
    let home = home();
    let before = changes(home.path());
    let late = now_ms() - 60_000;
    record(
        (0..40)
            .map(|_| (count(home.path(), "task"), late))
            .collect(),
    );
    assert_eq!(changes(home.path()) - before, 1);
    assert_eq!(total(home.path()), 40);
}

#[test]
fn counts_the_store_did_not_take_are_tried_once_more() {
    let home = home();
    let waiting = || Waiting {
        answer: Answer::of_hook_for_test(home.path(), HOOK_ROUTE, "task"),
        at_ms: now_ms(),
        retried: false,
    };
    let store = home.path().join(STORE_FILE_NAME);
    let away = home.path().join("away");
    let mut counts = vec![waiting(), waiting()];
    std::fs::rename(&store, &away).unwrap();
    write_counts(&mut counts);
    assert_eq!(counts.len(), 2);
    std::fs::rename(&away, &store).unwrap();
    write_counts(&mut counts);
    assert!(counts.is_empty());
    assert_eq!(total(home.path()), 2);

    // A store that stays away does not keep them forever.
    counts.push(waiting());
    std::fs::rename(&store, &away).unwrap();
    write_counts(&mut counts);
    write_counts(&mut counts);
    assert!(counts.is_empty());

    // Nor is one left waiting when someone waits for the recorder.
    counts.push(waiting());
    write_all(&mut counts);
    assert!(counts.is_empty());
}
