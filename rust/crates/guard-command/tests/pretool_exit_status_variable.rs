//! A test run whose exit status is kept in a variable.
//!
//! Agents send a test run's output to a log, keep the exit status, print the
//! end of the log and exit with the status they kept:
//! `python -m unittest discover > out.log 2>&1; status=$?; tail -12 out.log;
//! exit $status`. The assignment starts no program and only holds a number,
//! so the command runs in the workspace sandbox like the test run alone
//! does. A variable that holds anything other than the exit status keeps the
//! review it had.
#![cfg(unix)]
use crate::git_helper_fixture as fixture;
use fixture::*;
use serde_json::json;

const CONTAINED: &str = "native_workspace_containment_required";

fn verdict(home: &std::path::Path, cwd: &std::path::Path, command: &str) -> (String, String) {
    let controls = local_admin_controls(Vec::new());
    let result = evaluate_pre_tool_envelope_with_context(
        "codex",
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&controls),
        None,
        home.to_str(),
        cwd.to_str(),
    );
    (result.minimum_action, result.reason_code)
}

#[test]
fn a_kept_exit_status_runs_in_the_sandbox() {
    if !guard_command::pretool::workspace_sandbox_available() {
        return;
    }
    let root = std::env::temp_dir().join(format!("guard exit status {}", std::process::id()));
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let repository = root.join("repository");
    for directory in [&home, &repository] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let home = home.canonicalize().unwrap();
    let repository = repository.canonicalize().unwrap();
    git(&home, &repository, &["init", "--quiet"]);
    std::fs::write(repository.join("test_x.py"), "import unittest\n").unwrap();

    for command in [
        "python -m unittest discover > out.log 2>&1; status=$?; tail -12 out.log; exit $status",
        "python -m unittest discover; status=\"$?\"; exit \"$status\"",
        "python -m unittest discover; code=$?; exit $code",
        "python3 -c 'print(1)' > out.log 2>&1; status=$?; tail -1 out.log; exit $status",
    ] {
        assert_eq!(
            verdict(&home, &repository, command),
            ("sandbox-required".to_owned(), CONTAINED.to_owned()),
            "{command}"
        );
    }
    for command in [
        "python -m unittest discover; status=$?; cat ~/.ssh/id_rsa; exit $status",
        "python -m unittest discover > /tmp/x.log 2>&1; status=$?; tail /tmp/x.log; exit $status",
        "status=$(cat ~/.ssh/id_rsa); exit 0",
    ] {
        assert_ne!(
            verdict(&home, &repository, command).1,
            CONTAINED,
            "{command}"
        );
    }
}
