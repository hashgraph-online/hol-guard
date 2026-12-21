#![cfg(unix)]

use super::{execute, is_switch, parse, Host};
use guard_command::contained_entry;
use guard_egress_broker::gate as broker;
use serde_json::Value;
use std::path::Path;

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn run(home: &Path, items: &[&str], box_available: bool) -> (i32, Value, String) {
    let mut argv = args(&["--guard-home", home.to_str().unwrap(), "--json"]);
    argv.extend(args(items));
    let options = parse(&argv).unwrap().unwrap();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = execute(&options, &Host { box_available }, &mut out, &mut err);
    let text = String::from_utf8(out).unwrap();
    let report = serde_json::from_str(text.trim()).unwrap_or(Value::Null);
    (code, report, String::from_utf8(err).unwrap())
}

fn everything_off(home: &Path, harness: &str) -> bool {
    !contained_entry::enabled(Some(home), harness) && broker::enabled(home, harness).is_none()
}

#[test]
fn the_switch_verbs_are_told_apart_from_entry_and_mode() {
    assert!(is_switch(&args(&[
        "--guard-home",
        "h",
        "on",
        "--harness",
        "codex"
    ])));
    assert!(is_switch(&args(&["status"])));
    assert!(!is_switch(&args(&["--guard-home", "h", "entry", "on"])));
    assert!(!is_switch(&args(&["mode"])));
}

#[test]
fn on_turns_entry_and_broker_on_together_and_off_returns_both() {
    let home = tempfile::tempdir().unwrap();
    let (code, report, _) = run(home.path(), &["on", "--harness", "codex"], true);
    assert_eq!(code, 0);
    assert_eq!(report["status"], "ok");
    assert!(contained_entry::enabled(Some(home.path()), "codex"));
    assert!(broker::enabled(home.path(), "codex").is_some());
    assert!(everything_off(home.path(), "omp"));
    let row = &report["harnesses"][0];
    assert_eq!(row["contained_entry"], true);
    assert_eq!(row["broker"], true);
    assert_eq!(row["journal"], "ready");
    assert_eq!(row["rung"], 1);
    assert_eq!(row["self_check"], "unrun");
    assert!(row["next"]
        .as_str()
        .unwrap()
        .contains("self-check has not run"));

    let (code, report, _) = run(home.path(), &["off", "--harness", "codex"], true);
    assert_eq!(code, 0);
    assert!(everything_off(home.path(), "codex"));
    assert_eq!(report["harnesses"][0]["rung"], 0);
    let gate = contained_entry::read(home.path()).unwrap();
    assert!(gate.declined.contains("codex"));
}

#[test]
fn on_keeps_another_harnesss_broker_settings() {
    let home = tempfile::tempdir().unwrap();
    run(home.path(), &["on", "--harness", "codex"], true);
    run(home.path(), &["on", "--harness", "omp"], true);
    assert!(broker::enabled(home.path(), "codex").is_some());
    assert!(broker::enabled(home.path(), "omp").is_some());
    run(home.path(), &["off", "--harness", "codex"], true);
    assert!(everything_off(home.path(), "codex"));
    assert!(broker::enabled(home.path(), "omp").is_some());
    assert!(contained_entry::enabled(Some(home.path()), "omp"));
}

#[test]
fn a_host_without_the_sandbox_refuses_and_leaves_every_piece_off() {
    let home = tempfile::tempdir().unwrap();
    let (code, report, _) = run(home.path(), &["on", "--harness", "codex"], false);
    assert_eq!(code, 1);
    assert_eq!(report["status"], "refused");
    assert_eq!(report["failed_check"], "sandbox_unavailable");
    assert_eq!(report["every_piece_off"], true);
    assert!(everything_off(home.path(), "codex"));
}

#[test]
fn a_broken_broker_gate_refuses_and_is_not_overwritten() {
    let home = tempfile::tempdir().unwrap();
    let path = broker::gate_path(home.path());
    std::fs::write(&path, "not json").unwrap();
    let (code, report, _) = run(home.path(), &["on", "--harness", "codex"], true);
    assert_eq!(code, 1);
    assert_eq!(report["failed_check"], "egress_broker_gate_invalid");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "not json");
    assert!(everything_off(home.path(), "codex"));
}

#[test]
fn a_journal_that_cannot_open_refuses_and_leaves_every_piece_off() {
    let home = tempfile::tempdir().unwrap();
    // A file where the journal folder belongs.
    std::fs::write(home.path().join("journal"), "x").unwrap();
    let (code, report, _) = run(home.path(), &["on", "--harness", "codex"], true);
    assert_eq!(code, 1);
    assert_eq!(report["failed_check"], "undo_journal_unavailable");
    assert!(everything_off(home.path(), "codex"));
}

#[test]
fn a_failed_check_turns_off_a_harness_that_was_on() {
    let home = tempfile::tempdir().unwrap();
    run(home.path(), &["on", "--harness", "codex"], true);
    assert!(contained_entry::enabled(Some(home.path()), "codex"));
    let (code, _, _) = run(home.path(), &["on", "--harness", "codex"], false);
    assert_eq!(code, 1);
    assert!(everything_off(home.path(), "codex"));
}

#[test]
fn a_damaged_contained_entry_gate_refuses_and_changes_nothing() {
    let home = tempfile::tempdir().unwrap();
    let path = contained_entry::gate_path(home.path());
    std::fs::write(&path, "not json").unwrap();
    let (code, report, _) = run(home.path(), &["on", "--harness", "codex"], true);
    assert_eq!(code, 1);
    assert_eq!(report["failed_check"], "contained_entry_gate_invalid");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "not json");
    assert!(broker::enabled(home.path(), "codex").is_none());
}

#[test]
fn status_names_the_next_step_for_every_harness() {
    let home = tempfile::tempdir().unwrap();
    let (code, report, _) = run(home.path(), &["status"], true);
    assert_eq!(code, 0);
    let rows = report["harnesses"].as_array().unwrap();
    assert_eq!(rows.len(), contained_entry::HARNESSES.len());
    for row in rows {
        assert_eq!(row["rung"], 0);
        assert_eq!(row["contained_entry"], false);
        assert!(row["next"]
            .as_str()
            .unwrap()
            .starts_with("run: hol-guard sandbox on --harness "));
    }
    let (_, report, _) = run(home.path(), &["status"], false);
    assert!(report["harnesses"][0]["next"]
        .as_str()
        .unwrap()
        .contains("does not run on this host"));
}

#[test]
fn on_without_a_harness_and_an_unknown_harness_are_usage_errors() {
    assert!(parse(&args(&["--guard-home", "h", "on"])).is_err());
    assert!(parse(&args(&["--guard-home", "h", "on", "--harness", "nope"])).is_err());
    assert!(parse(&args(&["on", "--harness", "codex"])).is_err());
    assert!(parse(&args(&["--help"])).unwrap().is_none());
}

#[test]
fn on_and_off_leave_a_line_each_in_the_rung_timeline() {
    let home = tempfile::tempdir().unwrap();
    run(home.path(), &["on", "--harness", "codex"], true);
    run(home.path(), &["off", "--harness", "codex"], true);
    let rungs: Vec<(String, u8)> = crate::rung_timeline::read(home.path())
        .into_iter()
        .map(|entry| (entry.harness, entry.rung))
        .collect();
    assert_eq!(
        rungs,
        vec![("codex".to_owned(), 1), ("codex".to_owned(), 0)]
    );
}

#[test]
fn a_refused_on_leaves_the_harness_at_rung_zero_in_the_timeline() {
    let home = tempfile::tempdir().unwrap();
    let (code, _, _) = run(home.path(), &["on", "--harness", "codex"], false);
    assert_eq!(code, 1);
    let last = crate::rung_timeline::read(home.path()).pop().unwrap();
    assert_eq!((last.harness.as_str(), last.rung), ("codex", 0));
}
