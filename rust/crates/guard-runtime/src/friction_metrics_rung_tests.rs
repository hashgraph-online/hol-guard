use chrono::{TimeZone, Utc};
use rusqlite::{params, Connection};

use super::{report_split, segments, split, to_json};
use crate::friction_metrics_cli::Window;
use crate::rung_timeline::{append_at, read};

pub(super) fn schema(connection: &Connection) {
    connection
        .execute_batch(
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
}

pub(super) fn call(c: &Connection, id: &str, harness: &str, at: &str) {
    c.execute(
        "insert into native_hook_decision_receipts values (?1, ?2, 'PreToolUse', ?3)",
        params![id, harness, at],
    )
    .expect("receipt");
}

pub(super) fn ask(c: &Connection, id: &str, harness: &str, at: &str) {
    c.execute(
        "insert into approval_requests (request_id, harness, status, created_at)
         values (?1, ?2, 'pending', ?3)",
        params![id, harness, at],
    )
    .expect("ask");
}

fn window() -> Window {
    Window {
        since: "2026-01-01T00:00:00.000000+00:00".to_owned(),
        until: "2026-01-08T00:00:00.000000+00:00".to_owned(),
        days: 7,
    }
}

/// Two harnesses; `harness-a` is switched on at 2026-01-04 and off at
/// 2026-01-06. Three calls and one ask in each of its three stretches.
fn seeded() -> (Connection, tempfile::TempDir) {
    let c = Connection::open_in_memory().expect("open");
    schema(&c);
    for (n, day) in ["02", "03", "04", "05", "06", "07"].iter().enumerate() {
        let at = format!("2026-01-{day}T10:00:00.000001+00:00");
        for k in 0..3 {
            call(&c, &format!("a{n}{k}"), "harness-a", &at);
        }
        ask(&c, &format!("q{n}"), "harness-a", &at);
    }
    call(&c, "b0", "harness-b", "2026-01-05T10:00:00.000001+00:00");
    let home = tempfile::tempdir().expect("home");
    let on = Utc.with_ymd_and_hms(2026, 1, 4, 0, 0, 0).unwrap();
    let off = Utc.with_ymd_and_hms(2026, 1, 6, 0, 0, 0).unwrap();
    assert!(append_at(home.path(), "harness-a", 1, on));
    assert!(append_at(home.path(), "harness-a", 0, off));
    (c, home)
}

#[test]
fn counts_fall_in_the_rung_their_harness_stood_on() {
    let (c, home) = seeded();
    let w = window();
    let split = split(&c, &read(home.path()), &w.since, &w.until).expect("split");
    assert_eq!(split[&("harness-a".to_owned(), 0)], (12, 4));
    assert_eq!(split[&("harness-a".to_owned(), 1)], (6, 2));
    assert_eq!(split[&("harness-b".to_owned(), 0)], (1, 0));
}

#[test]
fn the_report_gives_the_rate_with_the_sandbox_on_and_off_as_two_numbers() {
    let (c, home) = seeded();
    let report = report_split(&c, home.path(), &window(), &[]);
    assert_eq!(report["sandboxOn"]["toolCalls"], 6);
    assert_eq!(report["sandboxOn"]["asks"], 2);
    assert_eq!(report["sandboxOn"]["asksPerThousandToolCalls"], 333.3);
    assert_eq!(report["sandboxOff"]["toolCalls"], 13);
    assert_eq!(report["sandboxOff"]["asks"], 4);
    assert_eq!(report["sandboxOff"]["asksPerThousandToolCalls"], 307.7);
    assert_eq!(report["rungs"].as_array().unwrap().len(), 2);
}

#[test]
fn an_excluded_harness_leaves_the_split() {
    let (c, home) = seeded();
    let w = window();
    let split = split(&c, &read(home.path()), &w.since, &w.until).expect("split");
    let report = to_json(&split, &["harness-a".to_owned()]);
    assert_eq!(report["sandboxOn"]["toolCalls"], 0);
    assert_eq!(report["sandboxOff"]["toolCalls"], 1);
}

#[test]
fn a_rung_set_before_the_window_carries_into_it() {
    let (c, home) = seeded();
    let before = Utc.with_ymd_and_hms(2025, 12, 1, 0, 0, 0).unwrap();
    assert!(append_at(home.path(), "harness-b", 3, before));
    let w = window();
    let split = split(&c, &read(home.path()), &w.since, &w.until).expect("split");
    assert_eq!(split[&("harness-b".to_owned(), 3)], (1, 0));
    let cuts = segments(&read(home.path()), "harness-a", &w.since, &w.until);
    assert_eq!(cuts.len(), 3);
    assert_eq!(cuts[0].2, 0);
    assert_eq!(cuts[1].2, 1);
    assert_eq!(cuts[2].2, 0);
}

#[test]
fn no_timeline_counts_everything_at_rung_zero() {
    let (c, _) = seeded();
    let empty = tempfile::tempdir().expect("empty");
    let report = report_split(&c, empty.path(), &window(), &[]);
    assert_eq!(report["sandboxOn"]["toolCalls"], 0);
    assert_eq!(report["sandboxOff"]["toolCalls"], 19);
}

#[test]
fn the_text_report_shows_both_numbers() {
    let (c, home) = seeded();
    let text = super::render(&report_split(&c, home.path(), &window(), &[]));
    assert!(text.contains("sandbox on"));
    assert!(text.contains("sandbox off"));
    assert_eq!(super::render(&serde_json::Value::Null), "");
}
