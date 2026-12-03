//! A Python probe fed from a quoted heredoc after a pytest run.
//!
//! Agents run the tests, then probe the code they just checked:
//! `python -m pytest -q tests/test_x.py && python - <<'EOF'`. A probe that
//! imports a module is taken after plain readers but was held after pytest,
//! so the agent waited for a review on ordinary work. The whole chain runs in
//! one workspace sandbox, and pytest already runs the project's code there, so
//! the run may lead the program. It may not follow it, and the program still
//! meets the script-file bar.

use crate::git_helper_fixture as fixture;
use fixture::FixtureCleanup;
use serde_json::json;
use std::path::{Path, PathBuf};

const CONTAINED: (&str, &str) = ("sandbox-required", "native_workspace_containment_required");

fn checkout(label: &str) -> (PathBuf, FixtureCleanup) {
    let root = std::env::temp_dir().join(format!(
        "guard-python-heredoc-pytest-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let project = root.join("project");
    std::fs::create_dir_all(project.join("pkg")).unwrap();
    std::fs::create_dir_all(project.join("tests")).unwrap();
    std::fs::write(project.join("pkg/__init__.py"), "X = 1\n").unwrap();
    std::fs::write(project.join("pkg/remote.py"), "import requests\n").unwrap();
    std::fs::write(
        project.join("tests/test_pkg.py"),
        "import pkg\n\ndef test_x():\n    assert pkg.X == 1\n",
    )
    .unwrap();
    std::fs::write(
        project.join("pyproject.toml"),
        "[project]\nname = \"pkg\"\n",
    )
    .unwrap();
    fixture::git(&root, &project, &["init", "--quiet", "-b", "main"]);
    let root = fixture::canonical_spelling(&root);
    (root.clone(), FixtureCleanup(root))
}

fn outcome(root: &Path, harness: &str, command: &str) -> (String, String) {
    let tool = if harness == "codex" { "shell" } else { "Bash" };
    let result = fixture::evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name":tool,"tool_input":{"command":command}}),
        Some(&fixture::local_admin_controls(Vec::new())),
        None,
        root.to_str(),
        root.join("project").to_str(),
    );
    (result.minimum_action, result.reason_code)
}

#[test]
fn a_probe_after_a_pytest_run_runs_in_the_workspace_sandbox() {
    let (root, _cleanup) = checkout("lead");
    let body = "<<'PY'\nimport pkg\nprint(pkg.X)\nPY";
    for command in [
        format!("pytest -q tests/test_pkg.py && python3 {body}"),
        format!("python -m pytest -q tests/test_pkg.py && python - {body}"),
        format!("pytest -q -x && python3 - {body}"),
        format!("pytest -q tests; git diff --stat; python3 - {body}"),
    ] {
        for harness in ["claude-code", "codex"] {
            let (action, reason) = outcome(&root, harness, &command);
            assert_eq!(
                (action.as_str(), reason.as_str()),
                CONTAINED,
                "{harness}: {command}"
            );
        }
    }
}

#[test]
fn a_pytest_run_after_the_probe_or_a_probe_that_would_not_fit_keeps_its_review() {
    let (root, _cleanup) = checkout("tail");
    let body = "<<'PY'\nimport pkg\nprint(pkg.X)\nPY";
    for command in [
        // The run would execute whatever the program prepared.
        format!("python3 - {body}\npytest -q tests/test_pkg.py"),
        // The lead does not admit what the program itself would not.
        "pytest -q tests && python3 - <<'PY'\nimport pkg.remote\nPY".to_string(),
        // An environment assignment changes what the run imports.
        format!("PYTHONPATH=/opt pytest -q && python3 - {body}"),
        format!("pytest -q | python3 - {body}"),
    ] {
        let (action, _) = outcome(&root, "claude-code", &command);
        assert!(
            action != "allow" && action != "sandbox-required",
            "{command}: {action}"
        );
    }
}
