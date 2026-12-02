#![cfg(windows)]
//! `ls ~/.nvm/versions/node/*/lib/node_modules` on Windows.
//!
//! The home glob screen judges the listing by the paths the glob matches and
//! accepted only paths made of root and plain components. A Windows home
//! begins with its drive (`C:`), so every match was refused and the listing
//! went to review.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

fn home() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/windows-home-listing-glob")
        .join(format!(
            "home-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    for version in ["v22.1.0", "v24.0.0"] {
        std::fs::create_dir_all(
            root.join(format!(".nvm/versions/node/{version}/lib/node_modules/npm")),
        )
        .unwrap();
    }
    std::fs::create_dir_all(root.join("project")).unwrap();
    std::fs::create_dir_all(root.join(".ssh")).unwrap();
    std::fs::write(root.join(".ssh/id_ed25519"), "INERT KEY\n").unwrap();
    let canonical = std::fs::canonicalize(root).unwrap();
    let text = canonical.to_string_lossy();
    PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text))
}

fn action(home: &Path, command: &str) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap_or_default(),
        environment_digest: "0".repeat(64),
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    let project = home.join("project");
    evaluate_pre_tool_envelope_with_execution_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        PathContext {
            home_dir: home.to_str(),
            cwd: project.to_str(),
            ..PathContext::default()
        },
        Some(&environment),
    )
    .minimum_action
}

#[test]
fn a_home_version_glob_lists_like_its_matches() {
    let home = home();
    for command in [
        "ls ~/.nvm/versions/node/*/lib/node_modules",
        "ls -la ~/.nvm/versions/node/v2*/lib",
    ] {
        assert_eq!(action(&home, command), "allow", "{command}");
    }
}

#[test]
fn a_home_glob_into_a_key_folder_keeps_its_review() {
    let home = home();
    assert_ne!(action(&home, "ls ~/.ss?/id_ed25519"), "allow");
}
