#![cfg(unix)]
//! `ls -l` and `ls -d` print a link named on the command line as the link
//! itself, so a pattern directly below `/tmp` lists names and never follows
//! one another user planted. The forms that follow links keep their review.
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
    action_in(home, &home.join("project"), harness, command)
}

fn action_in(home: &Path, cwd: &Path, harness: &str, command: &str) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: "/usr/bin:/bin".to_owned(),
        environment_digest: "0".repeat(64),
        environment_names: vec!["PATH".to_owned(), "HOME".to_owned()],
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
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
    assert!(PathBuf::from(format!("{p}-run")).is_dir());
    for harness in HARNESSES {
        for command in [
            format!("ls -la {p}*.sh"),
            format!("ls -d {p}-r?n"),
            format!("ls --numeric-uid-gid {p}*.sh"),
            format!("ls -lt {p}*.log"),
        ] {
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
            format!("ls -l {p}*"),
            format!("ls -d {p}*"),
            format!("ls -lL {p}*"),
            format!("ls -lH {p}*"),
            format!("ls -lR {p}*"),
            format!("ls -Il {p}*"),
            "ls -l /tmp/.guard-shared-*".to_owned(),
            "ls -l /tmp/id_*".to_owned(),
            format!("ls -d {p}-*-release.pem"),
            format!("ls -ld {p}*-prod.P12"),
            format!("ls -l {p}-?.p[e]m"),
        ] {
            let decided = action(&home, harness, &command);
            assert!(
                !decided.starts_with("allow"),
                "{harness}: {command}: {decided}"
            );
        }
    }
}

#[test]
fn a_second_separator_is_an_operand_the_listing_checks() {
    // `--` in the working directory links to the key folder.
    let (_root, home) = home();
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/id_ed25519"), "synthetic\n").unwrap();
    let cwd = home.join("project");
    std::os::unix::fs::symlink(home.join(".ssh"), cwd.join("--")).unwrap();
    let scratch = scratch();
    let p = &scratch.0;
    for harness in HARNESSES {
        for command in [
            format!("ls -la ./-- {p}*.sh"),
            format!("ls -la -- -- {p}*.sh"),
        ] {
            let decided = action(&home, harness, &command);
            assert!(
                !decided.starts_with("allow"),
                "{harness}: {command}: {decided}"
            );
        }
    }
}

/// A worded prefix such as `release-notes-` shares letters with
/// `private-key`, and a `*` after it could fill in a longer name holding that
/// marker. The listing proceeds while the pattern's own text names no
/// credential.
#[test]
fn a_long_listing_of_a_worded_temporary_prefix_proceeds() {
    let (_root, home) = home();
    let stem = format!(
        "/tmp/release-notes-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let seeded = format!("{stem}-listing.sh");
    std::fs::write(&seeded, "echo synthetic\n").unwrap();
    for harness in HARNESSES {
        for command in [
            format!("ls -la {stem}-*.sh 2>/dev/null | wc -l"),
            format!("ls -la {stem}-*.sh"),
            format!("ls -l {stem}*.sh"),
        ] {
            let decided = action(&home, harness, &command);
            assert!(
                decided.starts_with("allow"),
                "{harness}: {command}: {decided}"
            );
        }
        for command in [
            "ls -la /tmp/private-key*".to_owned(),
            "ls -la /tmp/credentials*".to_owned(),
            "ls -l /tmp/wallet.k*".to_owned(),
        ] {
            let decided = action(&home, harness, &command);
            assert!(
                !decided.starts_with("allow"),
                "{harness}: {command}: {decided}"
            );
        }
    }
    let _ = std::fs::remove_file(seeded);
}
