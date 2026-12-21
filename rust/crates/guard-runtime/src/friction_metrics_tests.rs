use chrono::{TimeZone, Utc};
use rusqlite::{params, Connection};

use super::query::{collect, collect_from, family, percentile, FAMILIES};
use super::{parse, render, report, window, Options, Window};

const SECRET_MARKER: &str = "synthetic-private-marker";

fn store() -> Connection {
    let connection = Connection::open_in_memory().expect("open");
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
    connection
}

#[allow(clippy::too_many_arguments)]
fn ask(
    c: &Connection,
    id: &str,
    harness: &str,
    kind: &str,
    hash: &str,
    status: &str,
    action: Option<&str>,
    watch: i64,
    summary: &str,
    at: &str,
) {
    c.execute(
        "insert into approval_requests (request_id, harness, artifact_id, artifact_type,
            artifact_hash, status, resolution_action, watch_only_observation, risk_summary,
            raw_command_text, created_at) values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            id,
            harness,
            format!("tool:{id}"),
            kind,
            hash,
            status,
            action,
            watch,
            summary,
            format!("cat /{SECRET_MARKER}"),
            at
        ],
    )
    .expect("ask");
}

fn receipt(c: &Connection, id: &str, harness: &str, event: &str, at: &str) {
    c.execute(
        "insert into native_hook_decision_receipts values (?1, ?2, ?3, ?4)",
        params![id, harness, event, at],
    )
    .expect("receipt");
}

fn activity(
    c: &Connection,
    id: &str,
    execution: &str,
    action: Option<&str>,
    reuse: &str,
    at: &str,
) {
    c.execute(
        "insert into command_activity (activity_id, occurred_at, execution_status,
            policy_action, approval_reuse_status) values (?1, ?2, ?3, ?4, ?5)",
        params![id, at, execution, action, reuse],
    )
    .expect("activity");
}

fn seeded() -> Connection {
    let c = store();
    let inside = "2026-01-05T10:00:00.000001+00:00";
    let before = "2025-12-20T10:00:00.000001+00:00";
    let after = "2026-01-09T00:00:00.000001+00:00";
    let unproven = format!("HOL Guard requires review because this command could not be confirmed near /{SECRET_MARKER}");
    ask(
        &c,
        "a1",
        "harness-a",
        "tool_call",
        "h1",
        "pending",
        None,
        0,
        &unproven,
        inside,
    );
    ask(
        &c,
        "a2",
        "harness-a",
        "tool_call",
        "h1",
        "resolved",
        Some("allow"),
        0,
        "HOL Guard requires fresh approval under the installed policy's secret screen.",
        inside,
    );
    ask(
        &c,
        "a3",
        "harness-b",
        "package_request",
        "h2",
        "resolved",
        Some("block"),
        0,
        "",
        inside,
    );
    ask(
        &c,
        "a4",
        "harness-b",
        "tool_call",
        "h3",
        "pending",
        None,
        1,
        "watch only",
        inside,
    );
    ask(
        &c,
        "a5",
        "harness-a",
        "tool_call",
        "h4",
        "resolved",
        Some("allow"),
        0,
        "",
        before,
    );
    ask(
        &c,
        "a6",
        "harness-a",
        "tool_call",
        "h5",
        "pending",
        None,
        0,
        "",
        after,
    );
    for index in 0..4 {
        receipt(&c, &format!("ra{index}"), "harness-a", "PreToolUse", inside);
    }
    receipt(&c, "rb0", "harness-b", "PreToolUse", inside);
    receipt(&c, "rb1", "harness-b", "PostToolUse", inside);
    receipt(&c, "rb2", "harness-b", "PreToolUse", before);
    activity(
        &c,
        "c1",
        "prevented",
        Some("block"),
        "not-applicable",
        inside,
    );
    activity(
        &c,
        "c2",
        "prevented",
        Some("sandbox-required"),
        "not-applicable",
        inside,
    );
    activity(
        &c,
        "c3",
        "confirmed_success",
        Some("allow"),
        "accepted",
        inside,
    );
    activity(&c, "c4", "confirmed_success", None, "accepted", before);
    c.execute(
        "insert into guard_events (event_name, payload_json, occurred_at) values ('contained_run_failed', '{}', ?1), ('approval.created', '{}', ?1)",
        params![inside],
    )
    .expect("event");
    c.execute(
        "insert into guard_events (event_name, payload_json, occurred_at) values ('approval.created', '{}', ?1)",
        params![before],
    )
    .expect("event");
    c
}

fn test_window() -> Window {
    Window {
        since: "2026-01-01T00:00:00.000000+00:00".to_string(),
        until: "2026-01-08T00:00:00.000000+00:00".to_string(),
        days: 7,
    }
}

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

#[test]
fn counts_follow_the_window_and_skip_watch_only_asks() {
    let counts = collect_from(&seeded(), &test_window()).expect("counts");
    assert_eq!(counts.all_time.asks, 5);
    assert_eq!(counts.all_time.unanswered, 2);
    assert_eq!(counts.all_time.allow, 2);
    assert_eq!(counts.all_time.block, 1);
    assert_eq!(counts.window_asks, 3);
    assert_eq!(counts.distinct_hashes, 2);
    assert_eq!(counts.distinct_ids, 3);
    assert_eq!(counts.harnesses["harness-a"].tool_calls, 4);
    assert_eq!(counts.harnesses["harness-a"].asks, 2);
    assert_eq!(counts.harnesses["harness-b"].tool_calls, 1);
    assert_eq!(counts.harnesses["harness-b"].asks, 1);
    assert_eq!((counts.reuse_accepted, counts.reuse_not_applicable), (1, 2));
    assert_eq!((counts.prevented_block, counts.prevented_sandbox), (1, 1));
    assert_eq!(counts.contained_failures, 1);
    let families: Vec<(&str, u64)> = counts
        .families
        .iter()
        .filter(|(_, n)| *n > 0)
        .copied()
        .collect();
    assert_eq!(
        families,
        vec![
            ("unproven_command", 1),
            ("package_policy", 1),
            ("secret_name_screen", 1)
        ]
    );
}

#[test]
fn report_rates_and_summary_exclusion() {
    let counts = collect_from(&seeded(), &test_window()).expect("counts");
    let value = report(&counts, &test_window(), &["harness-b".to_string()]);
    let rows = value["inWindow"]["harnesses"].as_array().expect("rows");
    assert_eq!(rows[0]["asksPerThousandToolCalls"], 500.0);
    assert_eq!(rows[1]["excludedFromSummary"], true);
    assert_eq!(value["inWindow"]["summary"]["asks"], 2);
    assert_eq!(value["inWindow"]["summary"]["toolCalls"], 4);
    assert_eq!(value["allTime"]["neverAnsweredShare"], 0.4);
}

#[test]
fn report_holds_aggregates_only() {
    let counts = collect_from(&seeded(), &test_window()).expect("counts");
    let value = report(&counts, &test_window(), &[]);
    let text = format!("{value}\n{}", render(&value));
    for leaked in [SECRET_MARKER, "tool:a1", "h1", "a2", "cat /"] {
        assert!(!text.contains(leaked), "report leaked {leaked}");
    }
}

#[test]
fn every_family_is_reported_in_a_fixed_order() {
    let counts = collect_from(&store(), &test_window()).expect("counts");
    let names: Vec<&str> = counts.families.iter().map(|(name, _)| *name).collect();
    assert_eq!(names, FAMILIES.to_vec());
    assert_eq!(family("tool_call", "anything else"), "other");
    assert_eq!(
        family("tool_call", "this command chains 3 steps"),
        "unproven_command"
    );
    assert_eq!(
        family(
            "tool_call",
            "HOL Guard requires review before this file read can execute."
        ),
        "file_tool_review"
    );
}

#[test]
fn empty_rates_are_null_not_zero() {
    let counts = collect_from(&store(), &test_window()).expect("counts");
    let value = report(&counts, &test_window(), &[]);
    assert!(value["inWindow"]["summary"]["asksPerThousandToolCalls"].is_null());
    assert!(value["allTime"]["neverAnsweredShare"].is_null());
    assert!(render(&value).contains("n/a"));
}

#[test]
fn the_store_is_opened_read_only() {
    let dir = std::env::temp_dir().join(format!("guard-metrics-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("guard.db");
    let seeded = seeded();
    seeded
        .backup(
            rusqlite::MAIN_DB,
            &path,
            None::<fn(rusqlite::backup::Progress)>,
        )
        .expect("copy");
    let before = std::fs::read(&path).expect("read");
    let counts = collect(&path, &test_window()).expect("counts");
    assert_eq!(counts.window_asks, 3);
    assert_eq!(std::fs::read(&path).expect("read"), before);
    assert_eq!(
        collect(&dir.join("missing.db"), &test_window()),
        Err("guard_store_unavailable")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn arguments_parse_and_reject_bad_values() {
    let options = parse(&args(&[
        "--guard-home",
        "home",
        "--json",
        "--days=3",
        "--exclude-harness",
        "x",
        "--exclude-harness=y",
    ]))
    .expect("parse");
    assert_eq!(options.guard_home.as_deref(), Some("home"));
    assert!(options.json);
    assert_eq!(options.days, Some(3));
    assert_eq!(options.exclude, vec!["x".to_string(), "y".to_string()]);
    assert!(parse(&args(&["--days", "0"])).is_err());
    assert!(parse(&args(&["--db"])).is_err());
    assert!(parse(&args(&["--surprise"])).is_err());
    assert!(parse(&args(&["-h"])).expect("help").help);
}

#[test]
fn window_text_compares_with_store_timestamps() {
    let now = Utc
        .with_ymd_and_hms(2026, 1, 8, 0, 0, 0)
        .single()
        .expect("now");
    let default = window(&Options::default(), now).expect("window");
    assert_eq!(default, test_window());
    let options = Options {
        until: Some("2026-01-08".to_string()),
        days: Some(1),
        ..Options::default()
    };
    let day = window(&options, now).expect("window");
    assert_eq!(day.since, "2026-01-07T00:00:00.000000+00:00");
    let options = Options {
        until: Some("2026-01-07T12:00:00.500000Z".to_string()),
        days: Some(1),
        ..Options::default()
    };
    let fraction = window(&options, now).expect("window");
    assert_eq!(fraction.until, "2026-01-07T12:00:00.500000+00:00");
    assert!("2026-01-07T12:00:00.250000+00:00" < fraction.until.as_str());
    let options = Options {
        until: Some("not a time".to_string()),
        ..Options::default()
    };
    assert!(window(&options, now).is_err());
}

#[test]
fn an_expired_ask_nobody_answered_still_counts_as_unanswered() {
    let c = store();
    let inside = "2026-01-05T10:00:00.000001+00:00";
    ask(
        &c,
        "e1",
        "harness-a",
        "tool_call",
        "h1",
        "expired",
        None,
        0,
        "",
        inside,
    );
    ask(
        &c,
        "e2",
        "harness-a",
        "tool_call",
        "h2",
        "expired",
        Some("allow"),
        0,
        "",
        inside,
    );
    ask(
        &c,
        "e3",
        "harness-a",
        "tool_call",
        "h3",
        "pending",
        None,
        0,
        "",
        inside,
    );
    let counts = collect_from(&c, &test_window()).expect("counts");
    assert_eq!(counts.all_time.asks, 3);
    assert_eq!(counts.all_time.unanswered, 2);
}

#[test]
fn a_window_older_than_the_retained_rows_is_marked_partial() {
    let c = seeded();
    let counts = collect_from(&c, &test_window()).expect("counts");
    let value = report(&counts, &test_window(), &[]);
    assert_eq!(value["retention"]["windowFullyRetained"], true);
    assert!(!render(&value).contains("not complete history"));

    let late = Window {
        since: "2025-06-01T00:00:00.000000+00:00".to_string(),
        until: "2026-01-08T00:00:00.000000+00:00".to_string(),
        days: 221,
    };
    let counts = collect_from(&c, &late).expect("counts");
    let value = report(&counts, &late, &[]);
    assert_eq!(value["retention"]["windowFullyRetained"], false);
    assert_eq!(
        value["retention"]["receiptsFrom"],
        "2025-12-20T10:00:00.000001+00:00"
    );
    assert!(render(&value).contains("not complete history"));
}

#[test]
fn an_empty_store_is_fully_retained() {
    let counts = collect_from(&store(), &test_window()).expect("counts");
    let value = report(&counts, &test_window(), &[]);
    assert_eq!(value["retention"]["windowFullyRetained"], true);
    assert!(value["retention"]["asksFrom"].is_null());
}

#[test]
fn an_old_ask_resolved_late_does_not_prove_the_window_was_kept() {
    // Maintenance prunes answered asks by when they were resolved. An ask
    // created before the window but expired inside it leaves no proof that
    // the window's own answered asks were all kept.
    let c = store();
    c.execute_batch("alter table approval_requests add column resolved_at text")
        .expect("column");
    let before = "2025-12-20T10:00:00.000001+00:00";
    let inside = "2026-01-05T10:00:00.000001+00:00";
    ask(
        &c,
        "old",
        "harness-a",
        "tool",
        "h1",
        "expired",
        None,
        0,
        "",
        before,
    );
    ask(
        &c,
        "new",
        "harness-a",
        "tool",
        "h2",
        "resolved",
        Some("allow"),
        0,
        "",
        inside,
    );
    c.execute(
        "update approval_requests set resolved_at = ?1 where request_id = 'old'",
        params!["2026-01-06T00:00:00.000000+00:00"],
    )
    .expect("resolve");
    let value = report(
        &collect_from(&c, &test_window()).unwrap(),
        &test_window(),
        &[],
    );
    assert_eq!(value["retention"]["asksFrom"], before);
    assert_eq!(value["retention"]["windowFullyRetained"], false);

    // Resolved before the window: the window's asks were never in reach.
    c.execute(
        "update approval_requests set resolved_at = ?1 where request_id = 'old'",
        params!["2025-12-21T00:00:00.000000+00:00"],
    )
    .expect("resolve");
    let value = report(
        &collect_from(&c, &test_window()).unwrap(),
        &test_window(),
        &[],
    );
    assert_eq!(value["retention"]["windowFullyRetained"], true);
}

#[test]
fn events_count_toward_retention_unless_a_workflow_record_keeps_them() {
    let c = store();
    let event = |at: &str| {
        c.execute(
            "insert into guard_events (event_name, payload_json, occurred_at) values ('e', '{}', ?1)",
            params![at],
        )
        .expect("event");
    };
    event("2025-12-20T00:00:00.000000+00:00");
    event("2026-01-05T00:00:00.000000+00:00");
    let value = report(
        &collect_from(&c, &test_window()).unwrap(),
        &test_window(),
        &[],
    );
    assert_eq!(
        value["retention"]["eventsFrom"],
        "2025-12-20T00:00:00.000000+00:00"
    );
    assert_eq!(value["retention"]["windowFullyRetained"], true);

    // Maintenance never deletes an event a workflow record points at, so an
    // old one of those proves nothing about the window.
    c.execute_batch(
        "create table guard_workflow_capability_receipts (event_id integer);
         insert into guard_workflow_capability_receipts values (1);",
    )
    .expect("kept");
    let value = report(
        &collect_from(&c, &test_window()).unwrap(),
        &test_window(),
        &[],
    );
    assert_eq!(
        value["retention"]["eventsFrom"],
        "2026-01-05T00:00:00.000000+00:00"
    );
    assert_eq!(value["retention"]["windowFullyRetained"], false);
}

fn finished(c: &Connection, run: &str, class: &str, duration_ms: u64, at: &str) {
    let payload = serde_json::json!({
        "run_id": run,
        "harness": "harness-a",
        "kind": "workspace-contained-v1",
        "exit_code": 0,
        "exit_class": class,
        "duration_ms": duration_ms,
    });
    c.execute(
        "insert into guard_events (event_name, payload_json, occurred_at) values ('contained_run_finished', ?1, ?2)",
        params![payload.to_string(), at],
    )
    .expect("finished run");
}

#[test]
fn finished_runs_are_counted_by_exit_class_with_duration_percentiles() {
    let c = seeded();
    let inside = "2026-01-03T00:00:00+00:00";
    for (index, duration) in [10, 20, 30, 40, 1000].into_iter().enumerate() {
        finished(&c, &format!("r{index}"), "success", duration, inside);
    }
    finished(&c, "r5", "failure", 50, inside);
    finished(&c, "r6", "not_runnable", 60, inside);
    finished(&c, "r7", "an-unknown-class", 70, inside);
    finished(&c, "r8", "success", 5, "2025-12-01T00:00:00+00:00");

    let counts = collect_from(&c, &test_window()).expect("counts");
    let value = report(&counts, &test_window(), &[]);
    let runs = &value["inWindow"]["containedRuns"];
    assert_eq!(runs["finished"], 8);
    assert_eq!(
        runs["byExitClass"],
        serde_json::json!({"success": 5, "failure": 2, "not_runnable": 1, "signal": 0})
    );
    assert_eq!(runs["durationMs"]["p50"], 40);
    assert_eq!(runs["durationMs"]["p95"], 1000);
    let text = render(&value);
    assert!(text
        .contains("Finished contained runs: 8 (5 success, 2 failure, 1 not runnable, 0 signal)"));
    // Runs recorded before denial capture existed are never counted as captured.
    assert_eq!(runs["denials"]["capturedRuns"], 0);
    assert!(runs["denials"]["boxInducedFailureRate"].is_null());
    assert!(!text.contains("r5"), "a run id never reaches the report");
}

#[test]
fn the_report_prints_p50_and_p95_for_every_stage_without_run_details() {
    let c = seeded();
    for (index, micros) in [900, 1_100, 1_300, 40_000].into_iter().enumerate() {
        let payload = serde_json::json!({
            "run_id": format!("run-{index}"),
            "exit_class": "success",
            "duration_ms": 10,
            "stages": {
                "spawn": {"count": 1, "micros": micros},
                "protected_name_search": {"count": 1, "micros": micros / 2},
            },
        });
        c.execute(
            "insert into guard_events (event_name, payload_json, occurred_at) values ('contained_run_finished', ?1, '2026-01-03T00:00:00+00:00')",
            params![payload.to_string()],
        )
        .expect("run");
    }
    let counts = collect_from(&c, &test_window()).expect("counts");
    let value = report(&counts, &test_window(), &[]);
    let rows = value["inWindow"]["containedRuns"]["stageTimings"]
        .as_array()
        .expect("stage rows");
    let row = |name: &str| rows.iter().find(|row| row["stage"] == name).unwrap();
    assert_eq!(row("spawn")["runs"], 4);
    assert_eq!(row("spawn")["p50Us"], 1_100);
    assert_eq!(row("spawn")["p95Us"], 40_000);
    assert_eq!(row("protected_name_search")["p95Us"], 20_000);
    assert!(row("decision")["p50Us"].is_null());
    let text = render(&value);
    assert!(text.contains("Contained-run stage timings, microseconds per run:"));
    assert!(text.contains("spawn"), "{text}");
    assert!(!text.contains("run-0"), "a run id never reaches the report");
}

#[test]
fn no_finished_runs_leave_percentiles_unknown() {
    let counts = collect_from(&store(), &test_window()).expect("counts");
    let value = report(&counts, &test_window(), &[]);
    assert_eq!(value["inWindow"]["containedRuns"]["finished"], 0);
    assert!(value["inWindow"]["containedRuns"]["durationMs"]["p50"].is_null());
    assert_eq!(percentile(&[], 50), None);
    assert_eq!(percentile(&[7], 95), Some(7));
    assert_eq!(percentile(&[1, 2, 3, 4], 50), Some(2));
    assert_eq!(percentile(&[1, 2, 3, 4], 95), Some(4));
}

fn captured(c: &Connection, run: &str, class: &str, capture: &str, denials: Option<u64>) {
    let mut payload = serde_json::json!({
        "run_id": run,
        "harness": "harness-a",
        "kind": "workspace-contained-v1",
        "exit_code": if class == "success" { 0 } else { 1 },
        "exit_class": class,
        "duration_ms": 10,
        "denial_capture": capture,
        "denial_count": denials,
    });
    if let Some(count) = denials.filter(|count| *count > 0) {
        payload["denials_by_operation"] = serde_json::json!({"file-write": count});
        payload["denials_by_path"] = serde_json::json!({"home": count - 1, "temp": 1});
    }
    c.execute(
        "insert into guard_events (event_name, payload_json, occurred_at) values ('contained_run_finished', ?1, ?2)",
        params![payload.to_string(), "2026-01-03T00:00:00+00:00"],
    )
    .expect("captured run");
}

#[test]
fn a_failure_with_a_denial_in_the_same_run_is_box_induced() {
    let c = seeded();
    captured(&c, "a", "failure", "macos_sandbox_log", Some(2));
    captured(&c, "b", "not_runnable", "macos_sandbox_log", Some(1));
    captured(&c, "c", "failure", "macos_sandbox_log", Some(0));
    captured(&c, "d", "success", "macos_sandbox_log", Some(4));
    captured(&c, "e", "success", "macos_sandbox_log", Some(0));
    // Not captured: never in the rate, whatever its exit.
    captured(&c, "f", "failure", "unavailable", None);
    captured(&c, "g", "unfinished", "unavailable", None);

    let counts = collect_from(&c, &test_window()).expect("counts");
    let value = report(&counts, &test_window(), &[]);
    let runs = &value["inWindow"]["containedRuns"];
    assert_eq!(runs["finished"], 6);
    assert_eq!(runs["unfinished"], 1);
    assert_eq!(
        runs["denials"],
        serde_json::json!({
            "capturedRuns": 5,
            "runsWithDenials": 3,
            "boxInducedFailures": 2,
            "boxInducedFailureRate": 0.4,
            "byOperation": {"file-write": 7},
            "byPath": {"home": 4, "temp": 3},
            "boxInducedNetworkByClient": {},
        })
    );
    let text = render(&value);
    assert!(
        text.contains("Captured denials by operation: file-write 7\n"),
        "{text}"
    );
    assert!(
        text.contains("Captured denials by path: home 4, temp 3\n"),
        "{text}"
    );
    assert!(text.contains("1 never reported an exit"), "{text}");
    assert!(
        text.contains("Box-induced failures: 2 of 5 runs with captured denials (rate 0.4)"),
        "{text}"
    );
}

#[test]
fn the_health_details_carry_the_last_week_of_contained_runs() {
    let c = store();
    captured(&c, "a", "failure", "macos_sandbox_log", Some(1));
    captured(&c, "b", "success", "macos_sandbox_log", Some(0));
    captured(&c, "c", "unfinished", "unavailable", None);
    let now = Utc.with_ymd_and_hms(2026, 1, 5, 0, 0, 0).unwrap();
    let health = super::health::from_connection(&c, now).expect("health");
    assert_eq!(
        health,
        serde_json::json!({
            "window_days": 7,
            "finished": 2,
            "unfinished": 1,
            "by_exit_class": {"success": 1, "failure": 1, "not_runnable": 0, "signal": 0},
            "duration_p50_ms": 10,
            "duration_p95_ms": 10,
            "captured_runs": 2,
            "box_induced_failures": 1,
            "box_induced_failure_rate": 0.5,
            "denials_by_operation": {"file-write": 1},
            "denials_by_path": {"home": 0, "temp": 1},
            "box_induced_network_denials_by_client": {},
        })
    );
    // A week later the same runs fall out of the window.
    let later = Utc.with_ymd_and_hms(2026, 1, 20, 0, 0, 0).unwrap();
    let health = super::health::from_connection(&c, later).expect("health");
    assert_eq!(health["finished"], 0);
    assert!(health["box_induced_failure_rate"].is_null());
}

#[test]
fn the_health_details_report_null_without_a_store() {
    let home = tempfile::tempdir().expect("home");
    let value = super::contained_run_health(
        home.path(),
        Utc::now(),
        std::time::Duration::from_millis(10),
    );
    assert!(value.is_null());
}

#[test]
fn the_dashboard_reads_the_same_report_from_the_store_file() {
    let c = store();
    captured(&c, "a", "failure", "macos_sandbox_log", Some(1));
    let home = tempfile::tempdir().expect("home");
    let path = home.path().join(super::STORE_FILE);
    c.execute("vacuum into ?1", params![path.to_string_lossy()])
        .expect("copy");
    let now = Utc.with_ymd_and_hms(2026, 1, 5, 0, 0, 0).unwrap();
    let busy = std::time::Duration::from_millis(10);
    let report = super::friction_report(home.path(), now, 7, busy).expect("report");
    assert_eq!(report["status"], "ok");
    assert_eq!(report["window"]["days"], 7);
    assert_eq!(report["inWindow"]["containedRuns"]["finished"], 1);
    assert_eq!(
        report["inWindow"]["summary"]["excludedHarnesses"],
        serde_json::json!([])
    );
    let empty = tempfile::tempdir().expect("empty home");
    assert!(super::friction_report(empty.path(), now, 7, busy).is_none());
}

#[test]
fn containment_receipts_count_as_reissues_unless_the_extension_runs_them() {
    let c = store();
    let inside = "2026-01-05T10:00:00.000001+00:00";
    let receipt =
        |id: &str, harness: &str, phase: &str, execution: &str, action: &str, at: &str| {
            c.execute(
                "insert into command_activity (activity_id, occurred_at, execution_status,
                policy_action, approval_reuse_status, harness, hook_phase)
             values (?1, ?2, ?3, ?4, 'not-applicable', ?5, ?6)",
                params![id, at, execution, action, harness, phase],
            )
            .expect("activity");
        };
    receipt(
        "a1",
        "harness-a",
        "pre",
        "prevented",
        "sandbox-required",
        inside,
    );
    receipt(
        "a2",
        "harness-a",
        "pre",
        "prevented",
        "sandbox-required",
        inside,
    );
    // A call the hook rewrote into the sink is recorded as the allow it was.
    receipt(
        "a3",
        "harness-a",
        "pre",
        "allowed_unconfirmed",
        "allow",
        inside,
    );
    receipt("a4", "harness-a", "pre", "prevented", "block", inside);
    receipt(
        "a5",
        "harness-a",
        "post",
        "prevented",
        "sandbox-required",
        inside,
    );
    receipt(
        "a6",
        "harness-a",
        "pre",
        "prevented",
        "sandbox-required",
        "2025-12-01T00:00:00+00:00",
    );
    // The extension runs the receipt in place, so the agent never sees it.
    receipt("o1", "omp", "pre", "prevented", "sandbox-required", inside);
    receipt(
        "b1",
        "harness-b",
        "pre",
        "prevented",
        "sandbox-required",
        inside,
    );

    let counts = collect_from(&c, &test_window()).expect("counts");
    let value = report(&counts, &test_window(), &["harness-b".to_string()]);
    let rows = value["inWindow"]["harnesses"].as_array().expect("rows");
    let row = |name: &str| {
        rows.iter()
            .find(|row| row["harness"] == name)
            .unwrap_or_else(|| panic!("{name} row"))
            .clone()
    };
    assert_eq!(row("harness-a")["containmentReceipts"], 2);
    assert_eq!(row("harness-a")["reissueRoundTrips"], 2);
    assert_eq!(row("omp")["containmentReceipts"], 1);
    assert_eq!(row("omp")["reissueRoundTrips"], 0);
    assert_eq!(row("harness-b")["reissueRoundTrips"], 1);
    assert_eq!(value["inWindow"]["summary"]["reissueRoundTrips"], 2);
    // A harness with no proven route to the box is named as the fallback.
    assert_eq!(row("harness-a")["delivery"], "receipt-reissue-fallback");
    assert_eq!(row("omp")["delivery"], "extension-runs-receipt");
    let text = render(&value);
    assert!(text.contains("2 re-issue round trips"), "{text}");
    assert!(text.contains("receipt-reissue-fallback"), "{text}");
}

/// A breakdown the collector could not have written is skipped, never
/// counted under a name it chose.
#[test]
fn a_malformed_denial_breakdown_is_skipped() {
    let mut classes = std::collections::BTreeMap::new();
    super::query::add_classes_for_test(
        &mut classes,
        Some(r#"{"file-write": 2, "Not A Class": 5, "network": -1, "x": "3"}"#.to_owned()),
    );
    super::query::add_classes_for_test(&mut classes, Some("not json".to_owned()));
    super::query::add_classes_for_test(&mut classes, None);
    assert_eq!(
        classes,
        [("file-write".to_owned(), 2)].into_iter().collect()
    );
}

#[test]
fn a_box_induced_failure_names_the_network_client_that_bypassed_the_proxy() {
    let c = seeded();
    let insert = |run: &str, class: &str, clients: serde_json::Value| {
        let payload = serde_json::json!({
            "run_id": run,
            "harness": "harness-a",
            "kind": "workspace-contained-v1",
            "exit_code": if class == "success" { 0 } else { 1 },
            "exit_class": class,
            "duration_ms": 10,
            "denial_capture": "macos_sandbox_log",
            "denial_count": 2,
            "denials_by_operation": {"network": 2},
            "denials_by_path": {"none": 2},
            "network_denials_by_client": clients,
        });
        c.execute(
            "insert into guard_events (event_name, payload_json, occurred_at) values ('contained_run_finished', ?1, ?2)",
            params![payload.to_string(), "2026-01-03T00:00:00+00:00"],
        )
        .expect("run");
    };
    insert("a", "failure", serde_json::json!({"curl": 2}));
    insert("b", "failure", serde_json::json!({"curl": 1, "other": 1}));
    // A run that succeeded despite its denials was not caused to fail.
    insert("c", "success", serde_json::json!({"node": 2}));
    // A class name the collector could not have written is ignored.
    insert("d", "failure", serde_json::json!({"Deploy Tool": 2}));

    let counts = collect_from(&c, &test_window()).expect("counts");
    let value = report(&counts, &test_window(), &[]);
    assert_eq!(
        value["inWindow"]["containedRuns"]["denials"]["boxInducedNetworkByClient"],
        serde_json::json!({"curl": 3, "other": 1})
    );
    assert!(
        render(&value)
            .contains("Network denials in box-induced failures, by client: curl 3, other 1\n"),
        "{}",
        render(&value)
    );
}

#[test]
fn a_receipt_asked_inside_a_contained_run_is_not_a_reissue() {
    let c = store();
    let activity = |id: &str, at: &str| {
        c.execute(
            "insert into command_activity (activity_id, occurred_at, execution_status,
                policy_action, approval_reuse_status, harness, hook_phase)
             values (?1, ?2, 'prevented', 'sandbox-required', 'not-applicable', 'harness-a', 'pre')",
            params![id, at],
        )
        .expect("activity");
    };
    // A run that took 4 s and ended at 10:00:10: the sink asked the resident for its own
    // receipts while it prepared and launched, and those are logged as prevented calls.
    c.execute(
        "insert into guard_events (event_name, payload_json, occurred_at)
         values ('contained_run_finished', '{\"harness\":\"harness-a\",\"duration_ms\":4000}',
                 '2026-01-05T10:00:10.000000+00:00')",
        [],
    )
    .expect("run");
    activity("in1", "2026-01-05T10:00:06.500000+00:00");
    activity("in2", "2026-01-05T10:00:09.900000+00:00");
    // A receipt a minute later is the agent being handed a deny it has to work around.
    activity("out1", "2026-01-05T10:01:10.000000+00:00");

    let counts = collect_from(&c, &test_window()).expect("counts");
    let value = report(&counts, &test_window(), &[]);
    let row = value["inWindow"]["harnesses"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|row| row["harness"] == "harness-a")
        .expect("row")
        .clone();

    assert_eq!(row["containmentReceipts"], 1);
    assert_eq!(row["reissueRoundTrips"], 1);
}

#[test]
fn every_ask_is_classed_and_the_protected_object_rate_is_reported() {
    let counts = collect_from(&seeded(), &test_window()).expect("counts");
    let classes: Vec<(&str, u64)> = counts.classes.clone();
    assert_eq!(
        classes,
        vec![
            ("protected_object_stop", 1),
            ("held_crossing", 1),
            ("folder_grant", 0),
            ("user_rule", 0),
            ("defect", 1),
        ]
    );
    assert_eq!(
        classes.iter().map(|(_, asks)| asks).sum::<u64>(),
        counts.window_asks
    );
    let value = report(&counts, &test_window(), &[]);
    let rows = value["inWindow"]["harnesses"].as_array().expect("rows");
    let protected: u64 = rows
        .iter()
        .map(|row| row["protectedObjectAsks"].as_u64().unwrap_or(0))
        .sum();
    assert_eq!(protected, 1);
    assert_eq!(value["inWindow"]["askClasses"][4]["class"], "defect");
    assert!(render(&value).contains("Ask classes:"));
}
