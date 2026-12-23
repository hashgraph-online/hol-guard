//! Which settings carries the Windows branch of `carry_settings` admits.

use super::{inherited_pythonpath_exported, windows_carry_admits};
use guard_contracts::PreToolResultV1;
use std::fs;
use std::path::Path;

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

/// The contained verdict the read-only pytest route gives the command
/// without its settings, on a virtual environment whose base Python is the
/// one a real Windows install has.
fn projected(reason_code: &str) -> PreToolResultV1 {
    let mut result = crate::pretool::evaluate_pre_tool_envelope(
        "omp",
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": "true"}}),
    );
    result.minimum_action = "sandbox-required".into();
    result.policy_action = "sandbox-required".into();
    result.decision = "deny".into();
    result.reason_code = reason_code.into();
    result
}

fn admits(reason_code: &str, command: &str) -> bool {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let app = home.join("app");
    fs::create_dir_all(app.join(".git")).unwrap();
    write(
        &app.join(".venv/pyvenv.cfg"),
        "home = C:\\Program Files\\Python312\n",
    );
    write(&app.join(".venv/bin/pytest"), "launcher");
    write(&app.join("src/pkg.py"), "");
    write(
        &app.join("tests/test_pkg.py"),
        "def test_one():\n    pass\n",
    );
    let (home, cwd) = (home.to_str().unwrap(), app.to_str().unwrap());
    let context = crate::pretool::PathContext {
        home_dir: Some(home),
        cwd: Some(cwd),
        ..Default::default()
    };
    windows_carry_admits(&projected(reason_code), command, context, false)
}

const PYTEST_READONLY: &str = "native_pytest_readonly_containment_required";

#[test]
fn a_lone_pytest_run_behind_a_workspace_pythonpath_moves_to_the_workspace_sandbox() {
    for command in [
        "PYTHONPATH=. .venv/bin/pytest -q",
        "PYTHONPATH=src .venv/bin/pytest -q",
        "PYTHONPATH=./src .venv/bin/pytest -q tests",
    ] {
        assert!(admits(PYTEST_READONLY, command), "{command}");
    }
}

#[test]
fn any_other_pytest_carry_keeps_its_review() {
    for command in [
        // Folders outside the workspace.
        "PYTHONPATH=.. .venv/bin/pytest -q",
        "PYTHONPATH=C:/Windows .venv/bin/pytest -q",
        "PYTHONPATH=/etc .venv/bin/pytest -q",
        // Another setting beside it.
        "PYTHONPATH=src FOO=1 .venv/bin/pytest -q",
        // More than the one pytest step.
        "PYTHONPATH=. .venv/bin/pytest -q && echo done",
        // Output written to a file the check cannot see.
        "PYTHONPATH=. .venv/bin/pytest -q > out.txt",
    ] {
        assert!(!admits(PYTEST_READONLY, command), "{command}");
    }
    // Another narrow profile's verdict is not read as the pytest route's.
    assert!(!admits(
        "native_vitest_readonly_containment_required",
        "PYTHONPATH=. .venv/bin/pytest -q"
    ));
}

#[test]
fn an_invalid_environment_stamp_reads_as_exporting_pythonpath() {
    let stamped = |names: &[&str], digest: String| guard_contracts::GuardExecutionEnvironmentV1 {
        environment_names: names.iter().map(|name| (*name).to_owned()).collect(),
        environment_digest: digest,
        ..Default::default()
    };
    let valid = "0".repeat(64);
    assert!(!inherited_pythonpath_exported(Some(&stamped(
        &["PATH"],
        valid.clone()
    ))));
    assert!(inherited_pythonpath_exported(Some(&stamped(
        &["PythonPath"],
        valid
    ))));
    // An unstamped or malformed environment proves no name is absent.
    assert!(inherited_pythonpath_exported(Some(&stamped(
        &["PATH"],
        String::new()
    ))));
    assert!(inherited_pythonpath_exported(Some(&stamped(
        &["PATH"],
        "z".repeat(64)
    ))));
}
