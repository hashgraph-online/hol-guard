use std::path::{Path, PathBuf};

use crate::pretool::workspace_contained::entry::tests::guard_home;
use crate::pretool::workspace_contained_tests::{controls, host, CONTAINED};
use crate::pretool::PathContext;

/// A home with two repositories, the first of them the session's.
fn home(label: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/narrower-sink-fixtures")
        .join(format!("writes-in-project-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for project in ["here", "other"] {
        let project = root.join(project);
        for folder in [".git/objects", ".git/refs/heads", ".git/hooks", "docs"] {
            std::fs::create_dir_all(project.join(folder)).unwrap();
        }
        std::fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(project.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
        std::fs::write(project.join("notes.md"), "one\n").unwrap();
        std::fs::write(project.join("Makefile"), "check:\n\t@echo fine\n").unwrap();
    }
    root.canonicalize().unwrap()
}

fn decide(command: &str, home: &Path, guard_home: &Path) -> String {
    let session = home.join("here");
    let context = PathContext {
        guard_home: guard_home.to_str(),
        ..PathContext::for_session(home.to_str(), session.to_str(), None)
    };
    crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "omp",
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls()),
        None,
        context,
        None,
    )
    .reason_code
}

fn commands(texts: &[&str], home: &Path) -> Vec<String> {
    let other = home.join("other").display().to_string();
    let here = home.join("here").display().to_string();
    texts
        .iter()
        .map(|text| text.replace("OTHER", &other).replace("HERE", &here))
        .collect()
}

/// Both leave the box's root to the `cd`: a log written there, and a program
/// fed to Python there.
#[test]
fn a_project_entered_first_may_hold_the_log_or_the_fed_program() {
    let home = home("quiet");
    let on = guard_home("redirect-project-on", &["omp"]);
    let off = guard_home("redirect-project-off", &[]);
    let quiet = [
        "cd OTHER && make check > build.log 2>&1",
        "cd OTHER && make check > build.log 2>&1; tail -5 build.log",
        "cd OTHER; make check >> build.log 2>&1",
        "cd OTHER\nmake check > docs/build.log",
        "cd OTHER && python3 - <<'EOF'\nimport json\nprint(json.dumps({}))\nEOF",
        "cd OTHER; python3 - <<'EOF'\nimport json\nprint(json.dumps({}))\nEOF\nls docs",
    ];
    for command in commands(&quiet, &home) {
        assert_eq!(
            decide(&command, &home, &on) == CONTAINED,
            host(),
            "{command}"
        );
        assert_ne!(decide(&command, &home, &off), CONTAINED, "{command}");
    }
}

#[test]
fn a_write_that_leaves_the_entered_project_keeps_its_review() {
    let home = home("held");
    let on = guard_home("redirect-project-held", &["omp"]);
    let held = [
        "cd OTHER && make check > .git/hooks/pre-commit",
        "cd OTHER && make check > ../build.log",
        "cd OTHER && make check > HERE/build.log",
        "cd OTHER && make check > ~/build.log",
        "cd OTHER && make check > build.log; cat ~/.ssh/id_rsa >> build.log",
        "cd OTHER && make check > build.log; rm -rf HERE",
        "cd OTHER && make check > build.log && cd - && make check > build.log",
        "cd OTHER || make check > build.log",
        "cd OTHER/missing\nmake check > build.log",
        "cd OTHER && python3 - <<'EOF'\nimport os\nos.remove('HERE/notes.md')\nEOF",
        "cd OTHER; python3 - <<'EOF'\nimport json\nprint(1)\nEOF\ncd -; make check",
    ];
    for command in commands(&held, &home) {
        assert_ne!(decide(&command, &home, &on), CONTAINED, "{command}");
    }
}
