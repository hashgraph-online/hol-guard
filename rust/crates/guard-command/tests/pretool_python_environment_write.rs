//! A Python program that reads or sets its own environment and also writes a
//! workspace file runs in the sandbox. `os.environ` is spelled with `.env` in
//! it, which the credential-file screen once read as a `.env` file, so the
//! write rule stayed uncertain and the program fell back to review. A real
//! `.env` file or a credential-named variable still keeps the review.
#![cfg(unix)]

use crate::git_helper_fixture as fixture;

use fixture::{evaluate_with_node_and_python, git_github_controls, FixtureCleanup};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const CONTAINED: &str = "native_workspace_containment_required";

fn fixture(name: &str) -> (PathBuf, PathBuf, FixtureCleanup) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/python-environment-write-tests")
        .join(format!(
            "{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
    let project = root.join("project");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    std::fs::write(project.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    let home = root.canonicalize().unwrap();
    let project = project.canonicalize().unwrap();
    (home.clone(), project, FixtureCleanup(home))
}

fn evaluate(home: &Path, project: &Path, command: &str) -> guard_contracts::PreToolResultV1 {
    evaluate_with_node_and_python(
        "claude-code",
        "PreToolUse",
        &serde_json::json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        Some(&git_github_controls("default", "default")),
        home,
        project.to_str(),
    )
}

#[test]
fn a_python_program_that_sets_its_pager_and_writes_a_file_runs_contained() {
    if !guard_command::pretool::workspace_sandbox_available() {
        return;
    }
    let (home, project, _cleanup) = fixture("allow");
    for command in [
        "python -c \"\nimport os, pathlib\np = pathlib.Path('pager.sh')\np.write_text('#!/bin/sh\\ncat')\np.chmod(0o755)\nos.environ['PAGER'] = str(p)\ndel os.environ['LESS']\n\"",
        "python -c \"\nimport os, pathlib\npathlib.Path('notes.txt').write_text('x')\nprint(os.environ.get('LANG'))\n\"",
    ] {
        let result = evaluate(&home, &project, command);
        assert_eq!(result.reason_code, CONTAINED, "{command}");
        assert_eq!(result.minimum_action, "sandbox-required", "{command}");
    }
}

#[test]
fn an_env_file_or_a_credential_variable_beside_the_write_keeps_review() {
    let (home, project, _cleanup) = fixture("review");
    for command in [
        "python3 -c \"import os; open('.env', 'w').write(os.environ.get('LANG', ''))\"",
        "python3 -c \"import os, pathlib; pathlib.Path('out.txt').write_text(os.environ['AWS_SECRET_ACCESS_KEY'])\"",
    ] {
        let result = evaluate(&home, &project, command);
        assert_ne!(result.reason_code, CONTAINED, "{command}");
        assert_ne!(result.decision, "allow", "{command}");
    }
}
