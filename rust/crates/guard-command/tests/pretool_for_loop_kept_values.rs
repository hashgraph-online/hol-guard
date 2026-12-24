#![cfg(unix)]
//! A value a `for` loop keeps and hands on is decided like the steps written
//! out once per word, and a part of a kept value prints like the whole.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

/// A home holding one project, removed when the guard drops. The root stays
/// below the target directory: `$TMPDIR` on macOS resolves under
/// `/private/var`, which the sensitive-root screen rejects.
fn home() -> (tempfile::TempDir, PathBuf) {
    let parent =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/pretool-for-loop-kept-values");
    std::fs::create_dir_all(&parent).unwrap();
    let root = tempfile::Builder::new()
        .prefix("home-")
        .tempdir_in(parent)
        .unwrap();
    let home = root.path().join("home");
    let project = home.join("project");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::write(project.join("README.md"), "# Fixture\n").unwrap();
    std::fs::write(project.join("src/a.md"), "a\n").unwrap();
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
fn a_git_or_github_step_reads_the_value_its_pass_kept() {
    let (_root, home) = home();
    for command in [
        r#"for n in 9 8; do h=$(gh pr view $n --json headRefOid --jq .headRefOid); gh run list --commit "$h"; done"#,
        r#"for n in 9 8; do h=$(gh pr view $n --json headRefOid --jq .headRefOid); gh api "repos/example-org/app/commits/$h/check-runs?per_page=100" --jq .total_count; done"#,
        r#"for r in HEAD main; do h=$(git rev-parse $r); git log -1 --oneline $h; done"#,
        r#"for r in HEAD main; do h=$(git rev-parse $r); echo "$r ${h:0:9}"; done"#,
        r#"for r in HEAD main; do h=$(git rev-parse $r); echo "${h:-none}"; git show --stat "$h" | head -5; done"#,
    ] {
        let action = action(&home, command);
        assert!(action.starts_with("allow "), "{command}: {action}");
    }
}

#[test]
fn a_kept_value_that_steers_a_step_keeps_its_stop() {
    let (_root, home) = home();
    for command in [
        "for n in 1 2; do h=$(cat names.txt); $h; done",
        "for n in 1 2; do h=$(cat names.txt); bash -c \"$h\"; done",
        "for n in 1 2; do h=$(cat names.txt); node $h; done",
        "for n in 1 2; do h=$(cat names.txt); git -c core.pager=\"$h\" log -1; done",
        "for n in 1 2; do h=$(cat names.txt); git push origin $h; done",
        "for n in 1 2; do h=$(cat names.txt); git branch -D $h; done",
        "for n in 1 2; do h=$(cat names.txt); gh pr merge $h; done",
        "for n in 1 2; do h=$(cat names.txt); gh api -X DELETE repos/example-org/app/$h; done",
        "for n in 1 2; do h=$(cat names.txt); echo \"${h:-$(id > a.txt)}\"; done",
        "for n in 1 2; do h=$(cat names.txt); echo \"${h:x[$(id)]}\"; done",
        "for n in 1 2; do h=$(cat names.txt); echo \"${h:=a}\"; done",
        "for n in 1 2; do h=$(cat names.txt); echo \"${h:0:9}\" | sh; done",
        "for n in 1 2; do h=$(cat names.txt); ${h:0:9}; done",
        "for n in 1 2; do h=$(cat names.txt); git log -1 ${h#x} --output=a.txt; done",
        "for n in 1 2; do echo \"${n:0:1}\"; h=$(cat names.txt); $h; done",
    ] {
        let action = action(&home, command);
        assert!(!action.starts_with("allow "), "{command}: {action}");
    }
}
