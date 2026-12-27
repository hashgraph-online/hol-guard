use rusqlite::{params, Connection};
use serde_json::json;

use super::*;

const SINCE: &str = "2026-01-01T00:00:00.000000+00:00";
const UNTIL: &str = "2026-01-08T00:00:00.000000+00:00";
const INSIDE: &str = "2026-01-03T00:00:00+00:00";

fn store() -> Connection {
    let connection = Connection::open_in_memory().expect("open");
    connection
        .execute_batch(
            "create table guard_events (
                event_id integer primary key autoincrement, event_name text not null,
                payload_json text not null, occurred_at text not null);",
        )
        .expect("schema");
    connection
}

fn run(connection: &Connection, payload: serde_json::Value, at: &str) {
    connection
        .execute(
            "insert into guard_events (event_name, payload_json, occurred_at) \
             values ('contained_run_finished', ?1, ?2)",
            params![payload.to_string(), at],
        )
        .expect("run");
}

fn stage<'a>(summaries: &'a [StageSummary], name: &str) -> &'a StageSummary {
    summaries
        .iter()
        .find(|summary| summary.stage == name)
        .expect("stage row")
}

#[test]
fn every_stage_is_listed_in_run_order_even_with_no_runs() {
    let summaries = summaries(&store(), SINCE, UNTIL).unwrap();
    let names: Vec<_> = summaries.iter().map(|summary| summary.stage).collect();
    assert_eq!(
        names,
        [
            "decision",
            "profile_preparation",
            "protected_name_search",
            "root_and_grant_checks",
            "cache_seeding",
            "box_programs",
            "box_workspace_index",
            "box_system_index",
            "box_mappings",
            "box_plan",
            "spawn",
            "sink_receipt",
            "teardown",
        ]
    );
    assert!(summaries
        .iter()
        .all(|summary| summary.runs == 0 && summary.p50_us.is_none() && summary.p95_us.is_none()));
}

#[test]
fn p50_and_p95_are_nearest_rank_over_each_runs_total() {
    let connection = store();
    for (index, micros) in [100, 200, 300, 400, 5_000].into_iter().enumerate() {
        run(
            &connection,
            json!({
                "run_id": format!("r{index}"),
                "exit_class": "success",
                "stages": {
                    "decision": {"count": 1, "micros": micros},
                    "spawn": {"count": 2, "micros": micros * 2},
                },
            }),
            INSIDE,
        );
    }
    let summaries = summaries(&connection, SINCE, UNTIL).unwrap();
    let decision = stage(&summaries, "decision");
    assert_eq!(
        (
            decision.runs,
            decision.intervals,
            decision.p50_us,
            decision.p95_us
        ),
        (5, 5, Some(300), Some(5_000))
    );
    let spawn = stage(&summaries, "spawn");
    assert_eq!(
        (spawn.runs, spawn.intervals, spawn.p50_us, spawn.p95_us),
        (5, 10, Some(600), Some(10_000))
    );
    assert_eq!(stage(&summaries, "teardown").runs, 0);
}

#[test]
fn only_runs_in_the_window_that_timed_a_stage_count() {
    let connection = store();
    let timed = json!({"stages": {"teardown": {"count": 1, "micros": 70}}});
    run(&connection, timed.clone(), INSIDE);
    run(&connection, timed, "2025-12-01T00:00:00+00:00");
    // Runs from before stages were timed, and unfinished ones, add nothing.
    run(&connection, json!({"exit_class": "success"}), INSIDE);
    run(&connection, json!({"exit_class": "unfinished"}), INSIDE);
    let summaries = summaries(&connection, SINCE, UNTIL).unwrap();
    assert_eq!(stage(&summaries, "teardown").runs, 1);
    assert_eq!(stage(&summaries, "teardown").p50_us, Some(70));
    assert_eq!(stage(&summaries, "decision").runs, 0);
}

#[test]
fn a_run_with_malformed_or_unknown_stages_is_left_out() {
    let connection = store();
    for stages in [
        json!({"command_text": {"count": 1, "micros": 5}}),
        json!({"spawn": {"count": 1, "micros": 5, "path": "x"}}),
        json!({"spawn": "slow"}),
        json!("spawn"),
        json!(7),
        json!(true),
        json!(false),
    ] {
        run(&connection, json!({"stages": stages}), INSIDE);
    }
    let summaries = summaries(&connection, SINCE, UNTIL).unwrap();
    assert!(summaries.iter().all(|summary| summary.runs == 0));
    run(
        &connection,
        json!({"stages": {"spawn": {"count": 2, "micros": 150}}}),
        INSIDE,
    );
    let mixed = super::summaries(&connection, SINCE, UNTIL).unwrap();
    let spawn = stage(&mixed, "spawn");
    assert_eq!(
        (spawn.runs, spawn.intervals, spawn.p50_us),
        (1, 2, Some(150))
    );
}

#[test]
fn the_json_rows_and_the_text_hold_counts_and_microseconds_only() {
    let connection = store();
    run(
        &connection,
        json!({"stages": {"decision": {"count": 1, "micros": 1_234}}}),
        INSIDE,
    );
    let rows = to_json(&summaries(&connection, SINCE, UNTIL).unwrap());
    assert_eq!(rows.as_array().unwrap().len(), 13);
    assert_eq!(
        rows[0],
        json!({"stage": "decision", "runs": 1, "intervals": 1, "p50Us": 1_234, "p95Us": 1_234})
    );
    assert!(rows[1]["p50Us"].is_null());
    let text = render(&rows);
    assert!(text.contains("Contained-run stage timings, microseconds per run:"));
    assert!(text.contains("decision"), "{text}");
    assert!(
        text.contains("p50     1234  p95     1234  (1 runs)"),
        "{text}"
    );
    assert!(text.contains("teardown"), "{text}");
    assert!(
        text.contains("p50      n/a  p95      n/a  (0 runs)"),
        "{text}"
    );
}

#[test]
fn a_report_with_no_timed_runs_says_so_in_one_line() {
    let rows = to_json(&summaries(&store(), SINCE, UNTIL).unwrap());
    assert_eq!(
        render(&rows),
        "Contained-run stage timings: none recorded yet\n"
    );
    assert_eq!(
        render(&serde_json::Value::Null),
        "Contained-run stage timings: none recorded yet\n"
    );
}
