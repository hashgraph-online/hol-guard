#![cfg(unix)]
//! A pattern with a wildcard folder, such as `*/notes.md` or `*/scan*`, read
//! or listed in a folder that also holds a hidden file. The shell continues
//! such a component only through a directory, so a file like `.seen` or
//! `.DS_Store` can never be part of the expansion, even under `dotglob`.
//! A hidden directory, or a hidden link, still keeps the review. The same
//! patterns spelled from the home or the root, without a `cd`, list what
//! the typed-out paths list.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

const HARNESSES: [&str; 5] = ["qoder", "codex", "claude-code", "omp", "zcode"];

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// A home with a project, a notes folder beside it that holds a hidden
/// marker file, and two folders whose hidden entry the shell could descend.
fn home() -> (tempfile::TempDir, PathBuf) {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/pretool-glob-hidden");
    std::fs::create_dir_all(&parent).unwrap();
    let root = tempfile::Builder::new()
        .prefix("home-")
        .tempdir_in(parent)
        .unwrap();
    let home = root.path().join("home");
    std::fs::create_dir_all(home.join("project/.git")).unwrap();
    write(home.join("project/README.md"), "# Fixture\n");
    write(home.join("lab/.seen"), "");
    write(home.join("lab/.DS_Store"), "");
    write(home.join("lab/reports/notes.md"), "fixture\n");
    write(home.join("lab/reports/summary.json"), "{}\n");
    write(home.join("lab/runs/daily/notes.md"), "fixture\n");
    write(home.join("vaulted/reports/notes.md"), "fixture\n");
    write(home.join("vaulted/.vault/notes.md"), "fixture\n");
    write(home.join(".ssh/id_rsa"), "synthetic key\n");
    write(home.join("linked/reports/notes.md"), "fixture\n");
    std::os::unix::fs::symlink(home.join(".ssh"), home.join("linked/.keys")).unwrap();
    write(home.join("leaky/reports/notes.md"), "fixture\n");
    std::fs::create_dir_all(home.join("leaky/keys")).unwrap();
    std::os::unix::fs::symlink(home.join(".ssh/id_rsa"), home.join("leaky/keys/notes.md")).unwrap();
    // A leaf name that is a link to a file a listing may name.
    std::fs::create_dir_all(home.join("pointed/reports")).unwrap();
    std::os::unix::fs::symlink(
        home.join("lab/reports/notes.md"),
        home.join("pointed/reports/notes-link"),
    )
    .unwrap();
    let home = std::fs::canonicalize(home).unwrap();
    (root, home)
}

fn action(home: &Path, harness: &str, command: &str) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: "/usr/bin:/bin".to_owned(),
        environment_digest: "0".repeat(64),
        environment_names: vec!["PATH".to_owned(), "HOME".to_owned()],
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    let cwd = home.join("project");
    let result = evaluate_pre_tool_envelope_with_execution_context(
        harness,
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
fn a_wildcard_folder_pattern_passes_a_hidden_file_beside_it() {
    let (_root, home) = home();
    let lab = home.join("lab").display().to_string();
    for command in [
        format!("cd {lab} && ls -d */scan* 2>/dev/null | head -20"),
        format!("cd {lab} && ls -d */scan* */*/scan* 2>/dev/null | head -20"),
        format!("cd {lab} && ls -d */*/scan*"),
        format!("cd {lab} && cat */notes.md"),
        format!("cd {lab} && head -5 */notes.md"),
        format!("cd {lab} && wc -l */*.md"),
        format!("cd {lab} && wc -l */*/notes.md"),
    ] {
        for harness in HARNESSES {
            let decided = action(&home, harness, &command);
            assert!(
                decided.starts_with("allow"),
                "{harness}: {command}: {decided}"
            );
        }
    }
}

#[test]
fn a_wildcard_folder_pattern_spelled_from_the_home_lists_its_matches() {
    let (_root, home) = home();
    let lab = home.join("lab").display().to_string();
    for command in [
        format!("ls -d {lab}/*/scan* 2>/dev/null | head -20"),
        format!("ls -d {lab}/*/notes*"),
        format!("ls -d {lab}/*/notes* {lab}/*/*/notes*"),
        format!("ls {lab}/*/notes.md"),
        format!("ls -la {lab}/*/notes.md"),
        format!("ls {lab}/*/*.md"),
        format!("ls -d {lab}/*/*/"),
        "ls -d ~/lab/*/notes*".to_owned(),
        "ls ~/lab/*/notes.md".to_owned(),
        format!("cat {lab}/*/notes.md"),
        format!("wc -l {lab}/*/*.md"),
    ] {
        for harness in HARNESSES {
            let decided = action(&home, harness, &command);
            assert!(
                decided.starts_with("allow"),
                "{harness}: {command}: {decided}"
            );
        }
    }
}

#[test]
fn a_wildcard_folder_pattern_spelled_from_the_home_keeps_hidden_and_linked_reviews() {
    let (_root, home) = home();
    let vaulted = home.join("vaulted").display().to_string();
    let linked = home.join("linked").display().to_string();
    let leaky = home.join("leaky").display().to_string();
    let pointed = home.join("pointed").display().to_string();
    let lab = home.join("lab").display().to_string();
    for command in [
        format!("ls -d {vaulted}/*/notes*"),
        format!("ls {vaulted}/*/notes.md"),
        format!("ls -d {linked}/*/id*"),
        format!("ls -la {linked}/*/notes.md"),
        format!("ls -la {leaky}/*/notes.md"),
        format!("cat {leaky}/*/notes.md"),
        format!("ls -la {leaky}/*/*.md"),
        format!("ls -d {pointed}/*/notes*"),
        format!("du -sh {lab}/*/missing*"),
        "du -sh ~/lab/*/missing*".to_owned(),
        "ls -d ~/*/.ssh*".to_owned(),
        "ls -la ~/*/*/id_rsa".to_owned(),
    ] {
        for harness in HARNESSES {
            let decided = action(&home, harness, &command);
            assert!(
                !decided.starts_with("allow"),
                "{harness}: {command}: {decided}"
            );
        }
    }
}

#[test]
fn a_hidden_folder_or_link_the_pattern_could_descend_keeps_its_review() {
    let (_root, home) = home();
    let lab = home.join("lab").display().to_string();
    let vaulted = home.join("vaulted").display().to_string();
    let linked = home.join("linked").display().to_string();
    for command in [
        format!("cd {vaulted} && cat */notes.md"),
        format!("cd {vaulted} && wc -l */*.md"),
        format!("cd {vaulted} && ls -d */scan*"),
        format!("cd {linked} && cat */id_rsa"),
        format!("cd {linked} && ls -d */id*"),
        format!("cd {linked} && wc -l */notes.md"),
        format!("cd {lab} && cat */.seen"),
        format!("cd {lab} && cat .*/notes.md"),
    ] {
        for harness in HARNESSES {
            let decided = action(&home, harness, &command);
            assert!(
                !decided.starts_with("allow"),
                "{harness}: {command}: {decided}"
            );
        }
    }
}
