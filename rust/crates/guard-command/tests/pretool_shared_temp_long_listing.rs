#![cfg(unix)]
//! `ls -l` and `ls -d` print a link named on the command line as the link
//! itself. `ls -d` lists the matched names. `ls -l` also lists a matched
//! directory, so a pattern that can name a credential directory keeps its
//! review. The forms that follow links keep their review.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

const HARNESSES: [&str; 3] = ["claude-code", "codex", "qoder"];

fn home() -> (tempfile::TempDir, PathBuf) {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/pretool-shared-temp");
    std::fs::create_dir_all(&parent).unwrap();
    let root = tempfile::Builder::new()
        .prefix("home-")
        .tempdir_in(parent)
        .unwrap();
    let home = root.path().join("home");
    std::fs::create_dir_all(home.join("project/.git")).unwrap();
    std::fs::write(home.join("project/README.md"), "# Fixture\n").unwrap();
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

/// A unique prefix in `/tmp`, removed when the test ends.
struct Scratch(String);

impl Drop for Scratch {
    fn drop(&mut self) {
        for suffix in ["-a.log", "-b.sh"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", self.0));
        }
        let _ = std::fs::remove_dir_all(format!("{}-run", self.0));
    }
}

fn scratch() -> Scratch {
    let stem = format!(
        "/tmp/build-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    std::fs::write(format!("{stem}-a.log"), "synthetic\n").unwrap();
    std::fs::write(format!("{stem}-b.sh"), "echo synthetic\n").unwrap();
    std::fs::create_dir_all(format!("{stem}-run")).unwrap();
    Scratch(stem)
}

#[test]
fn a_long_or_directory_listing_of_a_shared_temporary_pattern_proceeds() {
    let (_root, home) = home();
    let scratch = scratch();
    let p = &scratch.0;
    for harness in HARNESSES {
        for command in [format!("ls -la {p}*.sh"), format!("ls -d {p}-r*.sh")] {
            let decided = action(&home, harness, &command);
            assert!(
                decided.starts_with("allow"),
                "{harness}: {command}: {decided}"
            );
        }
    }
}

#[test]
fn a_listing_that_follows_links_keeps_its_review() {
    let (_root, home) = home();
    let scratch = scratch();
    let p = &scratch.0;
    for harness in HARNESSES {
        for command in [
            format!("ls {p}*.log"),
            format!("ls -1 {p}*.log"),
            format!("ls -lt {p}*.log"),
            format!("ls -l {p}*"),
            format!("ls -lL {p}*"),
            format!("ls -lH {p}*"),
            format!("ls -lR {p}*"),
            format!("ls -Il {p}*"),
            "ls -l /tmp/.guard-shared-*".to_owned(),
            "ls -l /tmp/id_*".to_owned(),
            "ls -lt /tmp/build-absent-*.log 2>/dev/null".to_owned(),
        ] {
            let decided = action(&home, harness, &command);
            assert!(
                !decided.starts_with("allow"),
                "{harness}: {command}: {decided}"
            );
        }
    }
}
