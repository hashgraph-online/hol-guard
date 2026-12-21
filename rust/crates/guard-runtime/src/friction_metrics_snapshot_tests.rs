use chrono::{TimeZone, Utc};
use rusqlite::{params, Connection};
use serde_json::Value;

use super::{execute, keep, read_held, report, write, FILE};
use crate::friction_metrics_cli::{Options, Window};
use crate::rung_timeline::append_at;

fn store(path: &std::path::Path) -> Connection {
    let c = Connection::open(path).expect("open");
    c.execute_batch(
        "create table approval_requests (
            request_id text primary key, harness text not null, artifact_id text,
            artifact_type text, artifact_hash text, status text not null,
            resolution_action text, watch_only_observation integer not null default 0,
            risk_summary text, raw_command_text text, created_at text not null);
         create table native_hook_decision_receipts (
            decision_id text primary key, harness text not null,
            event_name text not null, recorded_at text not null);
         create table command_activity (
            activity_id text primary key, occurred_at text not null,
            execution_status text not null, policy_action text,
            approval_reuse_status text not null,
            harness text not null default 'harness-a',
            hook_phase text not null default 'pre');
         create table guard_events (
            event_id integer primary key autoincrement, event_name text not null,
            payload_json text not null, occurred_at text not null);",
    )
    .expect("schema");
    c
}

fn call(c: &Connection, id: &str, at: &str) {
    c.execute(
        "insert into native_hook_decision_receipts values (?1, 'harness-a', 'PreToolUse', ?2)",
        params![id, at],
    )
    .expect("receipt");
}

fn ask(c: &Connection, id: &str, at: &str) {
    c.execute(
        "insert into approval_requests (request_id, harness, status, created_at)
         values (?1, 'harness-a', 'pending', ?2)",
        params![id, at],
    )
    .expect("ask");
}

fn resolved_ask(c: &Connection, id: &str, at: &str) {
    c.execute(
        "insert into approval_requests (request_id, harness, status, created_at)
         values (?1, 'harness-a', 'resolved', ?2)",
        params![id, at],
    )
    .expect("resolved ask");
}

/// A store whose oldest receipt and oldest resolved ask are from 2025-12-01,
/// and that holds two calls
/// and one ask on each of 2026-01-03 to 2026-01-09, with the sandbox switched
/// on for `harness-a` at the start of 2026-01-05.
fn seeded() -> (tempfile::TempDir, std::path::PathBuf) {
    let home = tempfile::tempdir().expect("home");
    let db = home.path().join("guard.db");
    let c = store(&db);
    call(&c, "old", "2025-12-01T10:00:00.000001+00:00");
    resolved_ask(&c, "old-ask", "2025-12-01T10:00:00.000001+00:00");
    for day in 3..=9 {
        let at = format!("2026-01-{day:02}T10:00:00.000001+00:00");
        call(&c, &format!("c{day}a"), &at);
        call(&c, &format!("c{day}b"), &at);
        ask(&c, &format!("q{day}"), &at);
    }
    drop(c);
    let on = Utc.with_ymd_and_hms(2026, 1, 5, 0, 0, 0).unwrap();
    assert!(append_at(home.path(), "harness-a", 1, on));
    (home, db)
}

fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 10, 12, 0, 0).unwrap()
}

fn window(days: i64) -> Window {
    Window {
        since: String::new(),
        until: "2026-01-10T00:00:00.000000+00:00".to_owned(),
        days,
    }
}

#[test]
fn only_days_the_store_holds_completely_are_written_and_each_once() {
    let (home, db) = seeded();
    let done = write(&db, home.path(), now()).expect("write");
    // 2025-12-02 to 2026-01-09 are complete; the 51 earlier days are not.
    assert_eq!((done.written, done.incomplete, done.held), (39, 51, 39));
    let again = write(&db, home.path(), now()).expect("write again");
    assert_eq!((again.written, again.held), (0, 39));
    assert!(home.path().join(FILE).is_file());
}

#[test]
fn reading_the_report_keeps_the_snapshots_current_without_a_schedule() {
    let (home, db) = seeded();
    keep(&db, home.path(), now());
    assert_eq!(read_held(home.path()).len(), 39);
    // The store prunes and gains a call on the 10th; the next day's read adds the
    // 10th and nothing already held is lost.
    let c = Connection::open(&db).expect("open");
    c.execute(
        "delete from native_hook_decision_receipts where recorded_at < '2026-01-08'",
        [],
    )
    .expect("prune");
    call(&c, "c10", "2026-01-10T10:00:00.000001+00:00");
    drop(c);
    let next = now() + chrono::Duration::days(1);
    keep(&db, home.path(), next);
    assert_eq!(read_held(home.path()).len(), 40);
    // A day already covered is not queried again: a deleted store changes nothing.
    std::fs::remove_file(&db).expect("remove");
    keep(&db, home.path(), next);
    assert_eq!(read_held(home.path()).len(), 40);
}

#[test]
fn a_thirty_day_window_is_fully_retained_from_snapshots_after_the_store_prunes() {
    let (home, db) = seeded();
    write(&db, home.path(), now()).expect("write");
    Connection::open(&db)
        .expect("open")
        .execute(
            "delete from native_hook_decision_receipts where recorded_at < '2026-01-06'",
            [],
        )
        .expect("prune");
    let done = write(&db, home.path(), now()).expect("write after prune");
    assert_eq!(done.written, 0);
    let month = report(home.path(), &window(30), &[]);
    assert_eq!(month["retention"]["windowFullyRetained"], true);
    assert_eq!(month["inWindow"]["toolCalls"], 14);
    assert_eq!(month["inWindow"]["asks"], 7);
    assert_eq!(month["inWindow"]["byRung"]["sandboxOn"]["toolCalls"], 10);
    assert_eq!(month["inWindow"]["byRung"]["sandboxOff"]["toolCalls"], 4);
    let long = report(home.path(), &window(40), &[]);
    assert_eq!(long["retention"]["windowFullyRetained"], false);
    assert_eq!(long["retention"]["daysHeld"], 39);
}

#[test]
fn an_empty_snapshot_file_is_never_fully_retained() {
    let home = tempfile::tempdir().expect("home");
    let none = report(home.path(), &window(7), &[]);
    assert_eq!(none["retention"]["windowFullyRetained"], false);
    assert!(read_held(home.path()).is_empty());
}

#[test]
fn bad_lines_are_skipped_and_a_snapshot_holds_counts_only() {
    let (home, db) = seeded();
    write(&db, home.path(), now()).expect("write");
    let file = home.path().join(FILE);
    let mut text = std::fs::read_to_string(&file).expect("read");
    assert!(text.contains("harness-a"));
    assert!(!text.contains("PreToolUse"));
    text.push_str("not json\n{\"day\":\"2026-02-30\",\"rows\":[]}\n");
    std::fs::write(&file, text).expect("write");
    assert_eq!(read_held(home.path()).len(), 39);
}

#[test]
fn the_command_writes_and_reads_snapshots() {
    let (home, _) = seeded();
    let mut options = Options {
        guard_home: Some(home.path().to_string_lossy().into_owned()),
        json: true,
        snapshot: true,
        ..Options::default()
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(execute(&options, &window(7), now(), &mut out, &mut err), 0);
    let written: Value = serde_json::from_slice(&out).expect("json");
    assert_eq!(written["snapshot"]["daysWritten"], 39);
    options.snapshot = false;
    options.from_snapshots = true;
    let mut out = Vec::new();
    assert_eq!(execute(&options, &window(7), now(), &mut out, &mut err), 0);
    let read: Value = serde_json::from_slice(&out).expect("json");
    assert_eq!(read["source"], "snapshots");
    assert_eq!(read["retention"]["windowFullyRetained"], true);
    options.snapshot = true;
    let mut out = Vec::new();
    assert_eq!(execute(&options, &window(7), now(), &mut out, &mut err), 2);
}

#[test]
fn a_named_store_is_never_merged_into_the_guard_home_history() {
    let (home, db) = seeded();
    let options = Options {
        guard_home: Some(home.path().to_string_lossy().into_owned()),
        db: Some(db.to_string_lossy().into_owned()),
        json: true,
        snapshot: true,
        ..Options::default()
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_ne!(execute(&options, &window(7), now(), &mut out, &mut err), 0);
    let said: Value = serde_json::from_slice(&out).expect("json");
    assert_eq!(said["code"], "snapshot_reads_the_guard_home_store");
    assert!(read_held(home.path()).is_empty());
}

#[test]
fn an_empty_approvals_table_does_not_certify_a_day() {
    let (home, db) = seeded();
    // Maintenance emptied the resolved asks while older receipts remain.
    Connection::open(&db)
        .expect("open")
        .execute(
            "delete from approval_requests where status != 'pending'",
            [],
        )
        .expect("prune asks");
    let done = write(&db, home.path(), now()).expect("write");
    assert_eq!((done.written, done.held), (0, 0));
    assert!(read_held(home.path()).is_empty());
}

#[test]
fn a_day_is_snapshotted_only_after_its_grace_has_passed() {
    let (home, db) = seeded();
    let just_after_midnight = Utc.with_ymd_and_hms(2026, 1, 10, 0, 30, 0).unwrap();
    write(&db, home.path(), just_after_midnight).expect("write");
    let held = read_held(home.path());
    assert!(held.contains_key("2026-01-08"));
    assert!(!held.contains_key("2026-01-09"));
    keep(&db, home.path(), just_after_midnight);
    assert!(!home.path().join(super::ATTEMPT_FILE).exists());
    write(&db, home.path(), now()).expect("write later");
    assert!(read_held(home.path()).contains_key("2026-01-09"));
}

#[test]
fn a_pass_that_saves_nothing_is_not_repeated_the_same_day() {
    let home = tempfile::tempdir().expect("home");
    let db = home.path().join("guard.db");
    let c = store(&db);
    // Only today's calls: no finished day can be certified.
    call(&c, "today", "2026-01-10T10:00:00.000001+00:00");
    keep(&db, home.path(), now());
    assert!(read_held(home.path()).is_empty());
    // History that would now certify the days arrives, but the day's pass is spent.
    call(&c, "old", "2025-12-01T10:00:00.000001+00:00");
    resolved_ask(&c, "old-ask", "2025-12-01T10:00:00.000001+00:00");
    keep(&db, home.path(), now());
    assert!(read_held(home.path()).is_empty());
    // The next day tries again, and `--snapshot` can always retry.
    keep(&db, home.path(), now() + chrono::Duration::days(1));
    assert!(!read_held(home.path()).is_empty());
}

#[test]
fn the_counts_and_the_retention_check_read_one_snapshot_of_the_store() {
    let (_home, db) = seeded();
    // The Guard store is in WAL mode, where a reader keeps its snapshot while a
    // writer commits.
    Connection::open(&db)
        .expect("open")
        .pragma_update(None, "journal_mode", "wal")
        .expect("wal");
    let connection = Connection::open(&db).expect("open");
    let window = Window {
        since: "2026-01-05T00:00:00.000000+00:00".to_owned(),
        until: "2026-01-06T00:00:00.000000+00:00".to_owned(),
        days: 1,
    };
    // A change committed after the counts were read cannot show up in `extra`.
    let (counts, later) = super::query::collect_with(&connection, &window, |c| {
        Connection::open(&db)
            .expect("writer")
            .execute("delete from native_hook_decision_receipts", [])
            .expect("prune");
        c.query_row(
            "select count(*) from native_hook_decision_receipts",
            [],
            |row| row.get::<_, i64>(0),
        )
    })
    .expect("collect");
    assert_eq!(
        counts.retained.receipts_from.as_deref().map(|t| &t[..10]),
        Some("2025-12-01")
    );
    assert_eq!(later, 15);
}
