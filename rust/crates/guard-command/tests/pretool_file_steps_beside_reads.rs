#![cfg(unix)]
//! A file step Guard clears alone is cleared beside steps that only print,
//! and stays in review beside a step that could change what was checked.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

/// A home holding one project, removed when the guard drops. The root stays
/// below the target directory: `$TMPDIR` on macOS resolves under
/// `/private/var`, which the sensitive-root screen rejects.
fn home() -> (tempfile::TempDir, PathBuf) {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/pretool-file-steps");
    std::fs::create_dir_all(&parent).unwrap();
    let root = tempfile::Builder::new()
        .prefix("home-")
        .tempdir_in(parent)
        .unwrap();
    let home = root.path().join("home");
    let project = home.join("project");
    std::fs::create_dir_all(project.join("docs")).unwrap();
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/id_rsa"), "fixture\n").unwrap();
    std::fs::create_dir_all(project.join("copied")).unwrap();
    std::fs::create_dir_all(home.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink(home.join("elsewhere"), project.join("out")).unwrap();
    std::fs::write(project.join("README.md"), "# Fixture\n").unwrap();
    std::fs::write(project.join("docs/a.md"), "a\n").unwrap();
    std::fs::write(project.join("docs/b.md"), "b\n").unwrap();
    let home = std::fs::canonicalize(home).unwrap();
    (root, home)
}

fn action(home: &Path, command: &str) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: "/usr/bin:/bin".to_owned(),
        environment_digest: "0".repeat(64),
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    let cwd = home.join("project");
    let result = evaluate_pre_tool_envelope_with_execution_context(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        PathContext {
            home_dir: home.to_str(),
            cwd: cwd.to_str(),
            ..PathContext::default()
        },
        Some(&environment),
    );
    format!("{} {}", result.minimum_action, result.reason_code)
}

#[test]
fn a_file_step_beside_steps_that_print_keeps_its_own_answer() {
    let (_root, home) = home();
    let mut failures = Vec::new();
    for command in [
        "cp README.md docs/a.md && echo ok",
        "cp README.md docs/new.md && echo ok",
        "echo start; cp README.md docs/a.md; ls docs",
        "cp README.md docs/a.md && cp README.md docs/b.md",
        "cp -p README.md docs/a.md && ls -la docs/a.md",
        "cp README.md docs/a.md && wc -l docs/a.md && date",
        "touch docs/new.md && cp README.md docs/a.md",
        "cp -r docs tree && echo ok",
        "mv docs/a.md docs/moved.md && echo ok",
        "mv docs/a.md docs/moved.md; ls docs",
        "touch docs/new.md; stat docs/a.md",
        "mv docs/a.md docs/moved.md 2>&1 && echo ok",
        "cp README.md docs/a.md 2>&1; ls docs",
        "cp docs/*.md copied/ && ls copied",
        "mkdir -p docs/new && date",
    ] {
        let action = action(&home, command);
        if !action.starts_with("allow ") {
            failures.push(format!("{command}: {action}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn a_file_step_beside_one_that_changes_what_was_checked_is_not_cleared() {
    let (_root, home) = home();
    let mut failures = Vec::new();
    for command in [
        // The second step writes over the only copy of the moved file.
        "mv docs/a.md docs/moved.md && cp README.md docs/moved.md",
        "mv docs/a.md docs/moved.md; mv docs/b.md docs/moved.md",
        "mv docs/a.md docs/moved.md && touch docs/a.md",
        // A link the copy or the read would follow.
        "ln -s ../.ssh docs/keys && cp README.md docs/keys/config",
        "cp -a docs tree && cat tree/a.md",
        "cp -P docs/a.md docs/new.md && echo ok",
        "cp -r docs tree && cp README.md tree/a.md",
        // The pattern was read before the new file it also matches was there.
        "touch docs/new.md; cp docs/*.md copied/",
        // The folder leads out of the project.
        "cp README.md out/new.md && echo ok",
        "cp README.md out/new.md 2>&1 && echo ok",
        "mv docs/a.md out/a.md && echo ok",
        // The step itself is not cleared alone.
        "cp ../.ssh/id_rsa docs/new.md && echo ok",
        "cp README.md ../.ssh/config && echo ok",
        "echo ok; mv README.md ../.ssh/config",
        // The steps of a pipeline run at the same time.
        "cp README.md docs/a.md 2>&1 | tail -3",
        // The copy is run, not printed.
        "cp docs/a.md docs/new.sh && sh docs/new.sh",
        "cd docs && cp ../README.md ../../.zshrc && echo ok",
    ] {
        let action = action(&home, command);
        if action.starts_with("allow ") {
            failures.push(format!("{command}: {action}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// The redirect is taken off before the steps are read, so the move would
/// otherwise look as if it stood beside a plain `echo`.
#[test]
fn a_move_beside_a_write_to_a_file_keeps_its_review() {
    let (_root, home) = home();
    for command in [
        "mv docs/a.md docs/moved.md && echo x > docs/moved.md",
        "mv docs/a.md docs/moved.md && printf x > docs/moved.md",
        "mv docs/a.md docs/moved.md; cat README.md > docs/moved.md",
        "echo x > docs/b.md; mv docs/b.md docs/moved.md",
    ] {
        let action = action(&home, command);
        assert!(action.starts_with("review "), "{command}: {action}");
    }
}
