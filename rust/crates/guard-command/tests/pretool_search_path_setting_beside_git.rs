//! A module search path in front of a test run, beside a Git read.
//!
//! Agents run a checkout's tests against its own sources with
//! `PYTHONPATH=. pytest -q` and then look at what they changed:
//! `PYTHONPATH=. pytest -q && git status --short`. The test run alone runs in
//! the workspace sandbox. With the Git read beside it the command blocked
//! outright, because an extension rule that governs Git reads matched the
//! `git status` step and any matched rule kept a command with a removed
//! setting failing closed. The shell applies the setting to `pytest` alone, so
//! the Git step is judged exactly as written, and the command runs in the
//! sandbox like each step does. A setting in front of the Git step itself, or
//! a step the sandbox does not take, keeps the answer it had.
#![cfg(unix)]
use crate::git_helper_fixture::*;
use serde_json::json;

const CONTAINED: &str = "native_workspace_containment_required";

fn verdict(home: &std::path::Path, cwd: &std::path::Path, command: &str) -> (String, String) {
    use std::os::unix::fs::PermissionsExt;
    let bin = home.join(".pyenv/versions/3.12.8/bin");
    std::fs::create_dir_all(&bin).unwrap();
    for name in ["pytest", "python3"] {
        let program = bin.join(name);
        std::fs::write(&program, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let controls = local_admin_controls(Vec::new());
    let result = evaluate_on_path(
        ("codex", "PreToolUse"),
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        (Some(&controls), None),
        (home.to_str(), cwd.to_str(), true),
        format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
    );
    (result.minimum_action, result.reason_code)
}

#[test]
fn a_search_path_for_the_test_run_leaves_the_git_read_beside_it_contained() {
    if !guard_command::pretool::workspace_sandbox_available() {
        return;
    }
    let root = tempfile::Builder::new()
        .prefix("guard search path ")
        .tempdir()
        .unwrap();
    let home = root.path().join("home");
    let repository = root.path().join("repository");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(repository.join("calc/tests")).unwrap();
    let home = home.canonicalize().unwrap();
    let repository = repository.canonicalize().unwrap();
    git(&home, &repository, &["init", "--quiet"]);
    {
        use std::os::unix::fs::PermissionsExt;
        let pytest = repository.join(".venv/bin/pytest");
        std::fs::create_dir_all(pytest.parent().unwrap()).unwrap();
        std::fs::write(&pytest, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&pytest, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(repository.join("calc/__init__.py"), "").unwrap();
    std::fs::write(
        repository.join("calc/tests/test_add.py"),
        "def test_add():\n    assert 1 + 1 == 2\n",
    )
    .unwrap();

    for command in [
        "PYTHONPATH=. pytest -q && git status --short",
        "PYTHONPATH=. pytest -q; git status --short",
        "PYTHONPATH=. pytest -q calc/tests/test_add.py && git diff --check && git diff --stat",
        "git status --short && PYTHONPATH=. pytest -q",
        "PYTHONPATH=. python3 -m pytest -q && git status --short",
        "PYTHONPATH=. .venv/bin/pytest -q && git status --short",
    ] {
        assert_eq!(
            verdict(&home, &repository, command),
            ("sandbox-required".to_owned(), CONTAINED.to_owned()),
            "{command}"
        );
    }
    for command in [
        "GIT_DIR=.. git status --short && PYTHONPATH=. pytest -q",
        "PYTHONPATH=. pytest -q && GIT_CONFIG_GLOBAL=x git status --short",
        "PYTHONPATH=. pytest -q && git push origin HEAD",
        "PYTHONPATH=. pytest -q && git -c core.pager=less log -1",
        "PYTHONPATH=. pytest -q && cat ~/.ssh/id_ed25519",
        "PYTHONPATH=. git status --short",
    ] {
        assert_ne!(
            verdict(&home, &repository, command).1,
            CONTAINED,
            "{command}"
        );
    }
}
