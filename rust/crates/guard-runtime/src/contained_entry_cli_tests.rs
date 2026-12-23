use super::{execute, parse, subcommand_index, Action, Host};
use guard_command::contained_entry;

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn run_in(home: &std::path::Path, items: &[&str]) -> (i32, String) {
    run_on(home, items, true)
}

fn run_on(home: &std::path::Path, items: &[&str], sandbox: bool) -> (i32, String) {
    let host = Host {
        platform: "linux",
        sandbox,
    };
    let mut argv = args(&["--guard-home", home.to_str().unwrap()]);
    argv.extend(args(items));
    let options = parse(&argv).unwrap();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = execute(&options, &host, &mut out, &mut err);
    (code, String::from_utf8(out).unwrap())
}

/// What `status` lists once `on` was turned on and `off` turned off: those
/// choices over what is on by default on this platform.
fn listed(on: &[&str], off: &[&str]) -> serde_json::Value {
    contained_entry::HARNESSES
        .iter()
        .copied()
        .filter(|harness| {
            on.contains(harness)
                || (contained_entry::on_by_default(harness) && !off.contains(harness))
        })
        .collect()
}

/// What `status` lists when no one has chosen.
fn defaults() -> serde_json::Value {
    listed(&[], &[])
}

#[test]
fn turning_entry_on_and_off_edits_only_the_named_harnesses() {
    let home = tempfile::tempdir().unwrap();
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
    assert_eq!(
        report["harnesses"],
        listed(&["codex"], &["omp", "oh-my-pi"])
    );
    assert!(!contained_entry::enabled(Some(home.path()), "omp"));

    let (code, out) = run_in(home.path(), &["entry", "off"]);
    assert_eq!(code, 0);
    assert!(out.contains("off for every harness"), "{out}");
    let gate = contained_entry::read(home.path()).unwrap();
    assert!(gate.harnesses.is_empty());
    assert_eq!(gate.declined.len(), contained_entry::HARNESSES.len());
}

/// Turning a harness off records a decline, so a later qualification of its
/// pair does not turn it back on; turning it on again clears the decline.
#[test]
fn a_choice_for_one_spelling_of_a_harness_holds_for_the_other() {
    for (named, other) in [("oh-my-pi", "omp"), ("omp", "oh-my-pi")] {
        let home = tempfile::tempdir().unwrap();
        let on = |name| contained_entry::enabled(Some(home.path()), name);
        run_in(home.path(), &["entry", "on", "--harness", named]);
        assert!(on(named) && on(other), "{named}");
        let (code, _) = run_in(home.path(), &["entry", "off", "--harness", named]);
        assert_eq!(code, 0);
        assert!(!on(named) && !on(other), "{named}");
        // Another harness keeps its own setting.
        assert_eq!(on("codex"), contained_entry::on_by_default("codex"));
    }
}

#[test]
fn off_records_a_decline_and_on_clears_it() {
    let home = tempfile::tempdir().unwrap();
    run_in(home.path(), &["entry", "off", "--harness", "codex"]);
    let gate = contained_entry::read(home.path()).unwrap();
    assert!(gate.declined.contains("codex"));
    assert!(
        !gate.turns_on("codex", true),
        "a decline holds against the default"
    );
    let (code, out) = run_in(
        home.path(),
        &["entry", "on", "--harness", "codex", "--json"],
    );
    assert_eq!(code, 0);
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["harnesses"], listed(&["codex"], &[]));
    let gate = contained_entry::read(home.path()).unwrap();
    assert!(gate.declined.is_empty());
    run_in(home.path(), &["entry", "off", "--harness", "codex"]);
    let gate = contained_entry::read(home.path()).unwrap();
    assert!(gate.harnesses.is_empty() && gate.declined.contains("codex"));
}

#[test]
fn status_reads_without_writing() {
    let home = tempfile::tempdir().unwrap();
    let (code, out) = run_in(home.path(), &["entry", "status", "--json"]);
    assert_eq!(code, 0);
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["harnesses"], defaults());
    assert!(!contained_entry::gate_path(home.path()).exists());
    let lock = home.path().join(".contained-entry-v1.lock");
    assert!(!lock.exists(), "status takes no lock");
}

#[test]
fn status_creates_nothing_and_off_records_itself_before_the_guard_home_exists() {
    let parent = tempfile::tempdir().unwrap();
    let home = parent.path().join("absent");
    let (code, out) = run_in(&home, &["entry", "status", "--json"]);
    assert_eq!(code, 0);
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["harnesses"], defaults());
    assert!(!home.exists(), "status creates nothing");

    let (code, _) = run_in(&home, &["entry", "off", "--harness", "codex", "--json"]);
    assert_eq!(code, 0);
    assert!(contained_entry::read(&home)
        .unwrap()
        .declined
        .contains("codex"));
}

#[test]
fn on_still_needs_a_guard_home_to_write_to() {
    let parent = tempfile::tempdir().unwrap();
    let home = parent.path().join("absent");
    let (code, _) = run_in(&home, &["entry", "on", "--harness", "codex"]);
    assert_eq!(code, 1);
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

/// The gate is per harness; the platform is the host's own, and a host where
/// the workspace sandbox does not run says the setting has no effect there.
#[test]
fn status_names_whether_the_setting_takes_effect_on_this_host() {
    let home = tempfile::tempdir().unwrap();
    run_in(home.path(), &["entry", "on", "--harness", "codex"]);
    let (_, out) = run_on(home.path(), &["entry", "status", "--json"], true);
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["platform"], "linux");
    assert_eq!(report["sandbox_available"], true);
    assert_eq!(report["effective"], listed(&["codex"], &[]));
    let (_, out) = run_on(home.path(), &["entry", "status", "--json"], false);
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["harnesses"], listed(&["codex"], &[]));
    assert_eq!(report["sandbox_available"], false);
    assert_eq!(report["effective"], serde_json::json!([]));
    let (_, out) = run_on(home.path(), &["entry", "status"], false);
    assert!(out.contains("keep their reviews here"), "{out}");
}

#[cfg(unix)]
#[test]
fn the_envelope_verb_takes_the_guard_home_the_cli_puts_before_it() {
    let forwarded = super::envelope_arguments(&args(&[
        "--guard-home",
        "/g",
        "envelope",
        "--harness",
        "codex",
        "--",
        "agent",
    ]))
    .unwrap();
    assert_eq!(
        forwarded,
        args(&["--guard-home", "/g", "--harness", "codex", "--", "agent"])
    );
    assert!(super::envelope_arguments(&args(&["--guard-home", "/g", "entry", "status"])).is_none());
    assert!(super::envelope_arguments(&args(&["entry", "on"])).is_none());
}

#[test]
fn the_subcommand_is_found_after_the_forwarded_guard_home() {
    // The public command forwards `--guard-home DIR` ahead of the subcommand.
    let forwarded = args(&["--guard-home", "/synthetic/home", "mode", "--json"]);
    assert_eq!(subcommand_index(&forwarded), Some(2));
    assert_eq!(subcommand_index(&args(&["mode"])), Some(0));
    let entry = args(&["--json", "--harness", "codex", "entry", "status"]);
    assert_eq!(subcommand_index(&entry), Some(3));
    assert_eq!(subcommand_index(&args(&["--guard-home", "x"])), None);
}

/// A gate that fails its checks still holds the user's declines, so a change
/// is refused and the file is left as it was instead of being replaced.
#[cfg(unix)]
#[test]
fn a_gate_that_fails_its_checks_is_left_in_place() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    run_in(home.path(), &["entry", "off", "--harness", "claude-code"]);
    let path = contained_entry::gate_path(home.path());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).unwrap();
    let before = std::fs::read(&path).unwrap();
    let (code, out) = run_in(
        home.path(),
        &["entry", "off", "--harness", "codex", "--json"],
    );
    assert_eq!(code, 1);
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["code"], "contained_entry_gate_invalid");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let gate = contained_entry::read(home.path()).unwrap();
    assert!(gate.declined.contains("claude-code"));
    assert!(!gate.declined.contains("codex"));
}
