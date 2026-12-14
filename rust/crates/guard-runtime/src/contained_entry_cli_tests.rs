use super::{execute, parse, Action};
use guard_command::contained_entry;

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn run_in(home: &std::path::Path, items: &[&str]) -> (i32, String) {
    let mut argv = args(&["--guard-home", home.to_str().unwrap()]);
    argv.extend(args(items));
    let options = parse(&argv).unwrap();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = execute(&options, &mut out, &mut err);
    (code, String::from_utf8(out).unwrap())
}

#[test]
fn turning_entry_on_and_off_edits_only_the_named_harnesses() {
    let home = tempfile::tempdir().unwrap();
    assert!(!contained_entry::enabled(Some(home.path()), "codex"));
    let (code, _) = run_in(
        home.path(),
        &["entry", "on", "--harness", "codex", "--harness", "omp"],
    );
    assert_eq!(code, 0);
    assert!(contained_entry::enabled(Some(home.path()), "codex"));
    assert!(contained_entry::enabled(Some(home.path()), "omp"));
    assert!(!contained_entry::enabled(Some(home.path()), "cursor"));

    let (code, out) = run_in(home.path(), &["entry", "off", "--harness", "omp", "--json"]);
    assert_eq!(code, 0);
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["harnesses"], serde_json::json!(["codex"]));
    assert!(!contained_entry::enabled(Some(home.path()), "omp"));

    let (code, out) = run_in(home.path(), &["entry", "off"]);
    assert_eq!(code, 0);
    assert!(out.contains("off for every harness"), "{out}");
    assert!(!contained_entry::gate_path(home.path()).exists());
}

#[test]
fn status_reads_without_writing() {
    let home = tempfile::tempdir().unwrap();
    let (code, out) = run_in(home.path(), &["entry", "status", "--json"]);
    assert_eq!(code, 0);
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["harnesses"], serde_json::json!([]));
    assert!(!contained_entry::gate_path(home.path()).exists());
}

#[test]
fn malformed_command_lines_are_refused() {
    for items in [
        &["entry"][..],
        &["entry", "on"],
        &["entry", "on", "--harness", "unknown-agent"],
        &["entry", "on", "off", "--harness", "codex"],
        &["on", "--harness", "codex"],
        &["entry", "on", "--harness"],
        &["entry", "on", "--harness", "--json"],
    ] {
        let mut argv = args(&["--guard-home", "/nonexistent-guard-home"]);
        argv.extend(args(items));
        assert!(parse(&argv).is_err(), "{items:?}");
    }
    assert!(parse(&args(&["entry", "status"])).is_err());
    let help = parse(&args(&["--help"])).unwrap();
    assert!(help.help);
    let status = parse(&args(&["--guard-home", "/g", "entry", "status"])).unwrap();
    assert_eq!(status.action, Some(Action::Status));
}
