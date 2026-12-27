#![cfg(unix)]

use super::{execute, is_switch, parse, Host};
use guard_command::contained_entry;
use guard_egress_broker::gate as broker;
use serde_json::Value;
use std::path::Path;

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn host(box_available: bool) -> Host {
    Host {
        box_available,
        outage: None,
    }
}

fn run(home: &Path, items: &[&str], box_available: bool) -> (i32, Value, String) {
    let mut argv = args(&["--guard-home", home.to_str().unwrap(), "--json"]);
    argv.extend(args(items));
    let options = parse(&argv).unwrap().unwrap();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = execute(&options, &host(box_available), &mut out, &mut err);
    let text = String::from_utf8(out).unwrap();
    let report = serde_json::from_str(text.trim()).unwrap_or(Value::Null);
    (code, report, String::from_utf8(err).unwrap())
}

/// The harnesses most tests switch, `cursor` and `grok`, are on by default on
/// no platform, so each starts with every piece off.
fn everything_off(home: &Path, harness: &str) -> bool {
    // A harness nobody turned on sits at the platform default.
    let chosen = contained_entry::read(home).is_some_and(|gate| gate.harnesses.contains(harness));
    let declined = contained_entry::read(home).is_some_and(|gate| gate.declined.contains(harness));
    let entry = contained_entry::enabled(Some(home), harness);
    !chosen
        && entry == (!declined && contained_entry::on_by_default(harness))
        && broker::enabled(home, harness).is_none()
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
    let (code, report, _) = run(home.path(), &["on", "--harness", "cursor"], true);
    assert_eq!(code, 0);
    assert_eq!(report["status"], "ok");
    assert!(contained_entry::enabled(Some(home.path()), "cursor"));
    assert!(broker::enabled(home.path(), "cursor").is_some());
    assert!(everything_off(home.path(), "grok"));
    let row = &report["harnesses"][0];
    assert_eq!(row["contained_entry"], true);
    assert_eq!(row["broker"], true);
    assert_eq!(row["journal"], "ready");
    // Every piece on is not rung 1: the box self-check has not passed yet.
    assert_eq!(row["rung"], 0);
    assert_eq!(row["self_check"], "unrun");
    assert!(row["next"]
        .as_str()
        .unwrap()
        .contains("self-check has not run"));

    let (code, report, _) = run(home.path(), &["off", "--harness", "cursor"], true);
    assert_eq!(code, 0);
    assert!(everything_off(home.path(), "cursor"));
    assert_eq!(report["harnesses"][0]["rung"], 0);
    let gate = contained_entry::read(home.path()).unwrap();
    assert!(gate.declined.contains("cursor"));
}

#[test]
fn one_spelling_of_a_harness_switches_the_other_too() {
    for (named, other) in [("oh-my-pi", "omp"), ("omp", "oh-my-pi")] {
        let home = tempfile::tempdir().unwrap();
        let entry = |name| contained_entry::enabled(Some(home.path()), name);
        let network = |name| broker::enabled(home.path(), name).is_some();
        let (code, _, _) = run(home.path(), &["on", "--harness", named], true);
        assert_eq!(code, 0);
        assert!(entry(named) && entry(other), "{named}");
        assert!(network(named) && network(other), "{named}");
        let (code, _, _) = run(home.path(), &["off", "--harness", named], true);
        assert_eq!(code, 0);
        assert!(!entry(named) && !entry(other), "{named}");
        assert!(!network(named) && !network(other), "{named}");
    }
}

#[test]
fn on_keeps_another_harnesss_broker_settings() {
    let home = tempfile::tempdir().unwrap();
    run(home.path(), &["on", "--harness", "cursor"], true);
    run(home.path(), &["on", "--harness", "grok"], true);
    assert!(broker::enabled(home.path(), "cursor").is_some());
    assert!(broker::enabled(home.path(), "grok").is_some());
    run(home.path(), &["off", "--harness", "cursor"], true);
    assert!(everything_off(home.path(), "cursor"));
    assert!(broker::enabled(home.path(), "grok").is_some());
    assert!(contained_entry::enabled(Some(home.path()), "grok"));
}

#[test]
fn a_host_without_the_sandbox_refuses_and_leaves_every_piece_off() {
    let home = tempfile::tempdir().unwrap();
    let (code, report, _) = run(home.path(), &["on", "--harness", "cursor"], false);
    assert_eq!(code, 1);
    assert_eq!(report["status"], "refused");
    assert_eq!(report["failed_check"], "sandbox_unavailable");
    assert_eq!(report["every_piece_off"], true);
    assert!(everything_off(home.path(), "cursor"));
}

#[test]
fn a_broken_broker_gate_refuses_and_is_not_overwritten() {
    let home = tempfile::tempdir().unwrap();
    let path = broker::gate_path(home.path());
    std::fs::write(&path, "not json").unwrap();
    let (code, report, _) = run(home.path(), &["on", "--harness", "cursor"], true);
    assert_eq!(code, 1);
    assert_eq!(report["failed_check"], "egress_broker_gate_invalid");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "not json");
    assert!(everything_off(home.path(), "cursor"));
}

#[test]
fn a_journal_that_cannot_open_refuses_and_leaves_every_piece_off() {
    let home = tempfile::tempdir().unwrap();
    // A file where the journal folder belongs.
    std::fs::write(home.path().join("journal"), "x").unwrap();
    let (code, report, _) = run(home.path(), &["on", "--harness", "cursor"], true);
    assert_eq!(code, 1);
    assert_eq!(report["failed_check"], "undo_journal_unavailable");
    assert!(everything_off(home.path(), "cursor"));
}

#[test]
fn a_failed_check_turns_off_a_harness_that_was_on() {
    let home = tempfile::tempdir().unwrap();
    run(home.path(), &["on", "--harness", "cursor"], true);
    assert!(contained_entry::enabled(Some(home.path()), "cursor"));
    let (code, _, _) = run(home.path(), &["on", "--harness", "cursor"], false);
    assert_eq!(code, 1);
    assert!(everything_off(home.path(), "cursor"));
}

#[test]
fn a_damaged_contained_entry_gate_refuses_and_changes_nothing() {
    let home = tempfile::tempdir().unwrap();
    let path = contained_entry::gate_path(home.path());
    std::fs::write(&path, "not json").unwrap();
    let (code, report, _) = run(home.path(), &["on", "--harness", "cursor"], true);
    assert_eq!(code, 1);
    assert_eq!(report["failed_check"], "contained_entry_gate_invalid");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "not json");
    assert!(broker::enabled(home.path(), "cursor").is_none());
}

#[test]
fn status_names_the_next_step_for_every_harness() {
    let home = tempfile::tempdir().unwrap();
    let (code, report, _) = run(home.path(), &["status"], true);
    assert_eq!(code, 0);
    let rows = report["harnesses"].as_array().unwrap();
    assert_eq!(rows.len(), contained_entry::HARNESSES.len());
    for row in rows {
        let harness = row["harness"].as_str().unwrap();
        let default = contained_entry::on_by_default(harness);
        assert_eq!(row["rung"], if default { 3 } else { 0 });
        assert_eq!(
            row["contained_entry"],
            contained_entry::on_by_default(harness)
        );
        // A default-on harness has a later step to name than turning on.
        if !contained_entry::on_by_default(harness) {
            assert!(row["next"]
                .as_str()
                .unwrap()
                .starts_with("run: hol-guard sandbox on --harness "));
        }
    }
    let (_, report, _) = run(home.path(), &["status"], false);
    // A default does nothing where the sandbox does not run.
    for row in report["harnesses"].as_array().unwrap() {
        assert_eq!(row["rung"], 0);
    }
    assert!(report["harnesses"][0]["next"]
        .as_str()
        .unwrap()
        .contains("does not run on this host"));
}

#[test]
fn on_without_a_harness_and_an_unknown_harness_are_usage_errors() {
    assert!(parse(&args(&["--guard-home", "h", "on"])).is_err());
    assert!(parse(&args(&["--guard-home", "h", "on", "--harness", "nope"])).is_err());
    assert!(parse(&args(&["on", "--harness", "cursor"])).is_err());
    assert!(parse(&args(&["--help"])).unwrap().is_none());
}

#[test]
fn on_and_off_leave_a_line_each_in_the_rung_timeline() {
    let home = tempfile::tempdir().unwrap();
    run(home.path(), &["on", "--harness", "cursor"], true);
    run(home.path(), &["off", "--harness", "cursor"], true);
    let rungs: Vec<(String, u8)> = crate::rung_timeline::read(home.path())
        .into_iter()
        .map(|entry| (entry.harness, entry.rung))
        .collect();
    assert_eq!(
        rungs,
        vec![("cursor".to_owned(), 0), ("cursor".to_owned(), 0)]
    );
}

fn self_check_record(home: &Path, name: &str, checked_at: u64, passed: bool) {
    let directory = home.join("egress-broker/self-check");
    std::fs::create_dir_all(&directory).unwrap();
    let body = serde_json::json!({
        "schema": "guard-egress-self-check.v1",
        "checked_at": checked_at,
        "harness": "cursor",
        "passed": passed,
        "probes": [],
    });
    std::fs::write(directory.join(name), body.to_string()).unwrap();
}

fn cursor_timeline(home: &Path) -> Vec<u8> {
    crate::rung_timeline::read(home)
        .into_iter()
        .filter(|entry| entry.harness == "cursor")
        .map(|entry| entry.rung)
        .collect()
}

#[test]
fn rung_one_needs_the_self_check_and_is_noted_once_it_passes() {
    let home = tempfile::tempdir().unwrap();
    run(home.path(), &["on", "--harness", "cursor"], true);
    assert_eq!(cursor_timeline(home.path()), vec![0]);
    // Reading the report before the check passes adds nothing.
    let (_, report, _) = run(home.path(), &["status", "--harness", "cursor"], true);
    assert_eq!(report["harnesses"][0]["rung"], 0);
    assert_eq!(cursor_timeline(home.path()), vec![0]);

    self_check_record(home.path(), "a.json", 10, true);
    let (_, report, _) = run(home.path(), &["status", "--harness", "cursor"], true);
    assert_eq!(report["harnesses"][0]["rung"], 1);
    assert_eq!(cursor_timeline(home.path()), vec![0, 1]);
    // The same rung read again is not noted again.
    run(home.path(), &["status", "--harness", "cursor"], true);
    assert_eq!(cursor_timeline(home.path()), vec![0, 1]);

    // A later failed check takes it back down, which a metrics read also notes.
    self_check_record(home.path(), "b.json", 20, false);
    super::note_rungs_for(home.path(), &host(true));
    assert_eq!(cursor_timeline(home.path()), vec![0, 1, 0]);
}

#[test]
fn a_refused_multi_harness_on_reports_one_json_document() {
    let home = tempfile::tempdir().unwrap();
    let (code, report, _) = run(
        home.path(),
        &["on", "--harness", "cursor", "--harness", "grok"],
        false,
    );
    assert_eq!(code, 1);
    assert_eq!(report["status"], "refused");
    assert_eq!(report["failed_check"], "sandbox_unavailable");
    let failures = report["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 2);
    assert!(failures
        .iter()
        .all(|failure| failure["every_piece_off"] == true));
    assert_eq!(report["harnesses"].as_array().unwrap().len(), 0);
}

#[test]
fn concurrent_switch_commands_keep_each_others_broker_settings() {
    for _ in 0..25 {
        let home = tempfile::tempdir().unwrap();
        std::thread::scope(|scope| {
            for harness in ["cursor", "grok"] {
                let path = home.path();
                scope.spawn(move || {
                    let (code, _, _) = run(path, &["on", "--harness", harness], true);
                    assert_eq!(code, 0);
                });
            }
        });
        for harness in ["cursor", "grok"] {
            assert!(broker::enabled(home.path(), harness).is_some());
            assert!(contained_entry::enabled(Some(home.path()), harness));
        }
    }
}

#[test]
fn a_refused_on_leaves_the_harness_at_rung_zero_in_the_timeline() {
    let home = tempfile::tempdir().unwrap();
    let (code, _, _) = run(home.path(), &["on", "--harness", "cursor"], false);
    assert_eq!(code, 1);
    let last = crate::rung_timeline::read(home.path()).pop().unwrap();
    assert_eq!((last.harness.as_str(), last.rung), ("cursor", 0));
}

/// A refused `on` is not a choice to turn a default off: contained entry stays
/// where the user left it, and the report says so instead of "nothing is on".
#[test]
fn a_refused_on_leaves_a_default_harness_at_its_default() {
    for harness in contained_entry::HARNESSES {
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join("journal"), "x").unwrap();
        let (code, report, _) = run(home.path(), &["on", "--harness", harness], true);
        assert_eq!(code, 1);
        let default = contained_entry::on_by_default(harness);
        assert_eq!(report["every_piece_off"], !default, "{harness}");
        assert_eq!(report["back_to_default"], default, "{harness}");
        assert_eq!(
            contained_entry::enabled(Some(home.path()), harness),
            default
        );
        assert!(broker::enabled(home.path(), harness).is_none());

        // A decline recorded earlier still stands after a refused `on`.
        run(home.path(), &["off", "--harness", harness], true);
        let (_, report, _) = run(home.path(), &["on", "--harness", harness], true);
        assert_eq!(report["every_piece_off"], true, "{harness}");
        assert!(!contained_entry::enabled(Some(home.path()), harness));
    }
}

#[test]
fn a_host_without_a_box_says_what_is_missing() {
    let home = tempfile::tempdir().unwrap();
    let report = |json: &[&str]| {
        let mut argv = args(&["status", "--harness", "cursor", "--guard-home"]);
        argv.push(home.path().to_str().unwrap().to_owned());
        argv.extend(args(json));
        let mut out = Vec::new();
        let host = Host {
            box_available: false,
            outage: Some(super::host::Outage {
                code: "blocked_by_apparmor",
                sentence: "AppArmor blocks it",
            }),
        };
        let options = parse(&argv).unwrap().unwrap();
        assert_eq!(execute(&options, &host, &mut out, &mut Vec::new()), 0);
        String::from_utf8(out).unwrap()
    };
    let row = serde_json::from_str::<Value>(&report(&["--json"])).unwrap()["harnesses"][0].clone();
    assert_eq!(row["box_outage"]["code"], "blocked_by_apparmor");
    assert_eq!(row["box_outage"]["message"], "AppArmor blocks it");
    assert!(report(&[]).contains("does not run on this host: AppArmor blocks it"));
    // A host with the box names no outage.
    let (_, report, _) = run(home.path(), &["status", "--harness", "cursor"], true);
    assert_eq!(report["harnesses"][0]["box_outage"], Value::Null);
}
