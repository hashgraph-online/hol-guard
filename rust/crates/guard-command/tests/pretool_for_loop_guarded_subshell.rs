#![cfg(unix)]
//! A `for` loop whose body tests a directory and then runs a read-only step
//! inside it from a subshell: `[ -d "$d" ] && (cd "$d" && echo ...)`. Each
//! body is decided like the list it writes out, so a read-only body proceeds
//! and a body that writes or escapes keeps its review.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

fn home() -> (tempfile::TempDir, PathBuf) {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-for-loop-guarded-subshell");
    std::fs::create_dir_all(&parent).unwrap();
    let root = tempfile::Builder::new()
        .prefix("home-")
        .tempdir_in(parent)
        .unwrap();
    let home = root.path().join("home");
    let project = home.join("project");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    for name in ["web", "api"] {
        std::fs::create_dir_all(project.join(name)).unwrap();
        std::fs::write(project.join(name).join("README.md"), "# Fixture\n").unwrap();
    }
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
fn a_guarded_subshell_read_in_a_loop_proceeds() {
    let (_root, home) = home();
    for command in [
        "for d in web api; do [ -d $d ] && (cd $d && echo $d); done",
        "for d in web api; do [ -d \"$d\" ] && (cd \"$d\" && ls); done",
        "for d in web api; do test -d $d && (cd $d && pwd && ls); done",
        "for d in web api; do [ -d $d ] && (cd $d && echo \"== $d\" && head -3 README.md); done",
        "for d in web api; do if [ -d $d ]; then (cd $d && ls); fi; done",
        "if [ -d web ]; then (cd web && ls); fi\nif [ -d api ]; then (cd api && ls); fi",
    ] {
        assert_eq!(
            action(&home, command),
            "allow native_exact_safe_command",
            "{command}"
        );
    }
}

#[test]
fn a_guarded_subshell_that_writes_keeps_its_review() {
    let (_root, home) = home();
    for command in [
        "for d in web api; do [ -d $d ] && (cd $d && rm -f README.md); done",
        "for d in web api; do [ -d $d ] && (cd $d && echo x > README.md); done",
        "for d in web /; do [ -d $d ] && (cd $d && rm -rf .); done",
    ] {
        assert!(
            !action(&home, command).starts_with("allow"),
            "{command} was allowed"
        );
    }
}
