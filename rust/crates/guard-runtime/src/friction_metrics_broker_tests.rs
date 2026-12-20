use std::path::Path;

use chrono::TimeZone;
use guard_egress_broker::audit_log::{AUDIT_FILE, MAX_AUDIT_BYTES, PREVIOUS_FILE};
use guard_egress_broker::custody::custody_directory;
use serde_json::json;

use super::{durations, render, report, to_json, TARGET_P95_US};

const SINCE: &str = "2026-12-01T00:00:00.000000+00:00";
const UNTIL: &str = "2026-12-08T00:00:00.000000+00:00";
const INSIDE: u64 = 1_796_300_000_000;

fn write_logs(home: &Path, previous: &str, current: &str) {
    let directory = custody_directory(home);
    std::fs::create_dir_all(&directory).expect("directory");
    for (name, text) in [(PREVIOUS_FILE, previous), (AUDIT_FILE, current)] {
        let path = directory.join(name);
        std::fs::write(&path, text).expect("log");
        // Owner-only, whatever the process umask: the reader refuses a log
        // another user could write.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
        }
    }
}

fn row(at: u64, route: &str, micros: u64) -> String {
    format!(
        "{}\n",
        json!({"at_ms": at, "route": route, "setup_us": micros, "host": "private.example", "session": "s"})
    )
}

#[test]
fn percentiles_are_nearest_rank_over_both_logs_and_the_window() {
    let home = tempfile::tempdir().expect("home");
    let previous: String = (1..=10).map(|n| row(INSIDE, "tunnel", n * 100)).collect();
    let current = [
        row(INSIDE, "tunnel", 1_000_000),
        row(INSIDE, "deny", 40),
        row(1, "tunnel", 9_999_999),
        row(u64::MAX, "tunnel", 9_999_999),
    ]
    .concat();
    write_logs(home.path(), &previous, &current);
    let rows = to_json(Some(home.path()), SINCE, UNTIL);
    assert_eq!(rows["timedRequests"], 12);
    // Sorted: 40, 100 ... 1000, 1_000_000. Nearest rank: p50 is the 6th, p95 the 12th.
    assert_eq!(rows["p50Us"], 500);
    assert_eq!(rows["p95Us"], 1_000_000);
    assert_eq!(rows["targetP95Us"], TARGET_P95_US);
    assert_eq!(rows["p95WithinTarget"], false);
    let tunnel = &rows["byRoute"][0];
    assert_eq!(tunnel["route"], "tunnel");
    assert_eq!(tunnel["requests"], 11);
    assert_eq!(tunnel["p50Us"], 600);
    assert_eq!(rows["byRoute"][1]["route"], "deny");
    assert_eq!(rows["byRoute"][1]["p95Us"], 40);
}

#[test]
fn malformed_unknown_and_untimed_rows_are_dropped() {
    let home = tempfile::tempdir().expect("home");
    let current = [
        "not json\n".to_owned(),
        "[1,2,3]\n".to_owned(),
        "\"text\"\n".to_owned(),
        format!("{}\n", json!({"at_ms": INSIDE, "route": "tunnel"})),
        format!(
            "{}\n",
            json!({"at_ms": INSIDE, "route": "tunnel", "setup_us": "12"})
        ),
        format!(
            "{}\n",
            json!({"at_ms": INSIDE, "route": "tunnel", "setup_us": -5})
        ),
        format!("{}\n", json!({"route": "tunnel", "setup_us": 5})),
        row(INSIDE, "a-route-this-build-does-not-know", 7),
        row(INSIDE, "registry", 250),
    ]
    .concat();
    write_logs(home.path(), "", &current);
    let rows = to_json(Some(home.path()), SINCE, UNTIL);
    assert_eq!(rows["timedRequests"], 1);
    assert_eq!(rows["p95Us"], 250);
    assert_eq!(rows["p95WithinTarget"], true);
}

#[test]
fn no_log_and_no_home_report_nothing_timed() {
    let home = tempfile::tempdir().expect("home");
    for rows in [
        to_json(Some(home.path()), SINCE, UNTIL),
        to_json(None, SINCE, UNTIL),
        to_json(Some(home.path()), "not a time", UNTIL),
    ] {
        assert_eq!(rows["timedRequests"], 0);
        assert_eq!(rows["p50Us"], json!(null));
        assert_eq!(rows["p95WithinTarget"], json!(null));
        assert_eq!(rows["byRoute"], json!([]));
        assert_eq!(
            render(&rows),
            "Broker time per request: none recorded yet\n"
        );
    }
    assert!(durations(home.path(), 0, u64::MAX, MAX_AUDIT_BYTES)
        .iter()
        .all(Vec::is_empty));
}

#[test]
fn the_text_and_json_carry_no_host_session_or_payload() {
    let home = tempfile::tempdir().expect("home");
    write_logs(home.path(), "", &row(INSIDE, "tunnel", 1_200));
    let rows = to_json(Some(home.path()), SINCE, UNTIL);
    let text = render(&rows);
    for output in [rows.to_string(), text.clone()] {
        assert!(!output.contains("private.example"), "{output}");
    }
    assert!(text.contains("p50 1200, p95 1200"), "{text}");
    assert!(text.contains("within the 5000 p95 target"), "{text}");
}

#[test]
fn a_p95_over_the_target_is_said_so() {
    let rows = report(vec![vec![TARGET_P95_US + 1], Vec::new()]);
    assert_eq!(rows["p95WithinTarget"], false);
    assert!(render(&rows).contains("over the 5000 p95 target"));
    let at = report(vec![vec![TARGET_P95_US]]);
    assert_eq!(at["p95WithinTarget"], true);
}

#[test]
fn the_metrics_text_carries_the_broker_rows_only_when_the_report_has_them() {
    let rows = report(vec![vec![900, 1_100]]);
    let with = super::super::render(&json!({"inWindow": {"brokerRequests": rows}}));
    assert!(with.contains("Broker time per request, microseconds: p50 900, p95 1100"));
    let without = super::super::render(&json!({"inWindow": {}}));
    assert!(!without.contains("Broker time per request"));
}

#[test]
fn a_window_bound_with_a_fraction_of_a_millisecond_is_kept() {
    let home = tempfile::tempdir().expect("home");
    // 2026-12-01T00:00:00.000Z and 2026-12-08T00:00:00.000Z, in milliseconds.
    let current = [
        row(1_796_083_200_000, "tunnel", 10),
        row(1_796_688_000_000, "tunnel", 20),
    ]
    .concat();
    write_logs(home.path(), "", &current);
    // 500 microseconds past each midnight: the first row precedes the start
    // and the second precedes the end.
    let rows = to_json(
        Some(home.path()),
        "2026-12-01T00:00:00.000500+00:00",
        "2026-12-08T00:00:00.000500+00:00",
    );
    assert_eq!(rows["timedRequests"], 1);
    assert_eq!(rows["p95Us"], 20);
}

fn total(home: &Path, cap: u64) -> usize {
    durations(home, 0, u64::MAX, cap).iter().map(Vec::len).sum()
}

#[test]
fn a_log_over_the_cap_reads_as_no_records() {
    let home = tempfile::tempdir().expect("home");
    let log = row(INSIDE, "tunnel", 100);
    write_logs(home.path(), "", &log);
    assert_eq!(total(home.path(), MAX_AUDIT_BYTES), 1);
    assert_eq!(total(home.path(), log.len() as u64), 1);
    assert_eq!(total(home.path(), log.len() as u64 - 1), 0);
}

#[test]
fn a_log_that_is_not_a_regular_file_reads_as_no_records() {
    let home = tempfile::tempdir().expect("home");
    write_logs(home.path(), "", "");
    let directory = custody_directory(home.path());
    // A directory where the current log belongs.
    std::fs::remove_file(directory.join(AUDIT_FILE)).expect("remove");
    std::fs::create_dir(directory.join(AUDIT_FILE)).expect("directory");
    assert_eq!(total(home.path(), MAX_AUDIT_BYTES), 0);
}

#[cfg(unix)]
#[test]
fn a_linked_log_reads_as_no_records() {
    let home = tempfile::tempdir().expect("home");
    let elsewhere = tempfile::tempdir().expect("elsewhere");
    let target = elsewhere.path().join("log.jsonl");
    std::fs::write(&target, row(INSIDE, "tunnel", 100)).expect("target");
    write_logs(home.path(), "", "");
    let directory = custody_directory(home.path());
    std::fs::remove_file(directory.join(AUDIT_FILE)).expect("remove");
    std::os::unix::fs::symlink(&target, directory.join(AUDIT_FILE)).expect("link");
    assert_eq!(total(home.path(), MAX_AUDIT_BYTES), 0);
}

#[test]
fn a_rotated_log_keeps_its_rows_in_the_previous_file() {
    let home = tempfile::tempdir().expect("home");
    write_logs(
        home.path(),
        &row(INSIDE, "tunnel", 100),
        &row(INSIDE, "deny", 5),
    );
    assert_eq!(total(home.path(), MAX_AUDIT_BYTES), 2);
    // The current log rotated away: its rows are now the previous log's and
    // the new current log is empty.
    write_logs(
        home.path(),
        &[row(INSIDE, "tunnel", 100), row(INSIDE, "deny", 5)].concat(),
        "",
    );
    assert_eq!(total(home.path(), MAX_AUDIT_BYTES), 2);
}

fn run_metrics(arguments: &[&str]) -> serde_json::Value {
    let arguments: Vec<String> = arguments.iter().map(|text| (*text).to_owned()).collect();
    let options = super::super::parse(&arguments).expect("parse");
    let now = chrono::Utc.with_ymd_and_hms(2026, 12, 8, 0, 0, 0).unwrap();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(super::super::execute(&options, now, &mut out, &mut err), 0);
    serde_json::from_slice(&out).expect("json")
}

fn empty_store(path: &Path) {
    let connection = rusqlite::Connection::open(path).expect("open");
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

#[test]
fn a_store_named_with_db_leaves_the_broker_rows_out() {
    let home = tempfile::tempdir().expect("home");
    let other = tempfile::tempdir().expect("other");
    write_logs(home.path(), "", &row(INSIDE, "tunnel", 100));
    empty_store(&home.path().join("guard.db"));
    empty_store(&other.path().join("guard.db"));
    let home_text = home.path().to_string_lossy().into_owned();
    let db_text = other.path().join("guard.db").to_string_lossy().into_owned();
    let live = run_metrics(&["--json", "--guard-home", &home_text, "--until", UNTIL]);
    assert_eq!(live["inWindow"]["brokerRequests"]["timedRequests"], 1);
    let named = run_metrics(&[
        "--json",
        "--guard-home",
        &home_text,
        "--db",
        &db_text,
        "--until",
        UNTIL,
    ]);
    assert_eq!(named["inWindow"]["brokerRequests"]["timedRequests"], 0);
}
