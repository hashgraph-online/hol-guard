#![cfg(windows)]
//! `shasum -a 256 -c checksums.sha256` on Windows.
//!
//! The check-list proof needs the list file to stay what it was when Guard
//! read it. On Windows that is shown by walking from the user profile down to
//! the list: every directory and the file itself owned by the current user and
//! writable only by trusted principals, with no reparse point on the way. The
//! proof used to be Unix-only, so every checksum verification on Windows went
//! to review.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

fn action(command: &str, home: &Path, cwd: &Path) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap_or_default(),
        environment_digest: "0".repeat(64),
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    evaluate_pre_tool_envelope_with_execution_context(
        "omp",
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
    )
    .minimum_action
}

/// A fixture folder under the user's real profile, removed when dropped.
/// The proof only accepts a list below the profile Windows reports, so a
/// fixture inside a checkout elsewhere (such as a CI workspace on another
/// drive) would keep its review whatever the change does.
struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> Fixture {
    let nonce = crate::unique_nanos::unique_nanos();
    let profile = guard_runtime_windows_process::user_profile_directory()
        .expect("the user profile directory");
    let root = profile
        .join("AppData")
        .join("Local")
        .join("Temp")
        .join(format!(
            "hg-digest-check-list-{}-{nonce}",
            std::process::id()
        ));
    std::fs::create_dir_all(root.join("work/app/src")).unwrap();
    std::fs::write(root.join("work/app/src/one.ts"), "export const one = 1;\n").unwrap();
    std::fs::write(
        root.join("work/app/checksums.sha256"),
        "da06bab3153e17a1c6e39e5dc52ecc8c3f20101ec0698b2759751efca0001e77  src/one.ts\n",
    )
    .unwrap();
    let canonical = std::fs::canonicalize(root).unwrap();
    let text = canonical.to_string_lossy();
    Fixture(PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text)))
}

#[test]
fn a_checksum_list_in_the_workspace_is_verified_without_review() {
    let fixture = fixture();
    let home = &fixture.0;
    let app = home.join("work").join("app");
    for command in [
        "shasum -a 256 -c checksums.sha256",
        "sha256sum -c checksums.sha256",
    ] {
        assert_eq!(action(command, home, &app), "allow", "{command}");
    }
}

#[test]
fn a_checksum_list_read_from_a_pipe_keeps_its_review() {
    let fixture = fixture();
    let home = &fixture.0;
    let app = home.join("work").join("app");
    assert_ne!(
        action("cat checksums.sha256 | sha256sum -c", home, &app),
        "allow"
    );
}
