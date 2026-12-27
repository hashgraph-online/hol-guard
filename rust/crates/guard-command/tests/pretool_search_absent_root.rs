#![cfg(unix)]
//! A search tool pointed at a folder that does not exist.
//!
//! Agents search a folder they expect before checking that it is there, and
//! the host's `Grep` or `Glob` finds nothing. Every directory proof needed a
//! directory to walk, so such a search was reviewed although it could reach
//! no file. A missing folder is now allowed wherever the shell already allows
//! `grep -rn` or `ls` on it; a probe for a credential store keeps its review.
use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

struct Home {
    root: PathBuf,
    home: PathBuf,
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn write(path: PathBuf, bytes: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// A home with a `project` workspace and an `elsewhere` folder beside it. The
/// root stays below the target directory: `$TMPDIR` on macOS resolves under
/// `/private/var`, which the sensitive-root screen rejects.
fn home() -> Home {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-search-absent-root")
        .join(format!(
            "home-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    let project = root.join("home/project");
    write(project.join("src/main.py"), b"print('notes')\n");
    write(project.join("scripts/release/notes.sh"), b"echo notes\n");
    write(root.join("home/elsewhere/notes.md"), b"# Notes\n");
    let home = std::fs::canonicalize(root.join("home")).unwrap();
    Home { root, home }
}

fn verdict(home: &Home, harness: &str, tool: &str, input: Value) -> String {
    let result = evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": tool, "tool_input": input}),
        None,
        None,
        home.home.to_str(),
        home.home.join("project").to_str(),
    );
    format!("{} / {}", result.minimum_action, result.reason_code)
}

/// The search calls each harness makes, by tool name, over `path`.
fn searches(path: &str) -> Vec<(&'static str, &'static str, Value)> {
    let mut calls = Vec::new();
    for harness in ["claude-code", "qoder"] {
        calls.push((
            harness,
            "Grep",
            json!({"-n": true, "glob": "*.sh", "output_mode": "content", "path": path, "pattern": "notes"}),
        ));
        calls.push((harness, "Grep", json!({"path": path, "pattern": "notes"})));
        calls.push((harness, "Glob", json!({"path": path, "pattern": "*"})));
    }
    calls.push(("cursor", "Grep", json!({"path": path, "pattern": "notes"})));
    calls.push(("grok", "grep", json!({"path": path, "pattern": "notes"})));
    // Oh My Pi's `grep` keeps its missing-path answer, which tells the agent
    // the path is wrong without an approval; its `glob` lists by name.
    calls.push(("omp", "glob", json!({"path": path, "pattern": "*"})));
    calls.push(("omp", "glob", json!({"path": path})));
    calls
}

#[test]
fn a_search_of_a_missing_folder_in_the_workspace_is_allowed() {
    let home = home();
    let project = home.home.join("project");
    for path in [
        project.join("scripts/git").to_str().unwrap().to_owned(),
        project
            .join("build/generated/out")
            .to_str()
            .unwrap()
            .to_owned(),
        "scripts/git".to_owned(),
    ] {
        for (harness, tool, input) in searches(&path) {
            let result = verdict(&home, harness, tool, input.clone());
            assert!(
                result.starts_with("allow "),
                "{harness} {tool} {input} => {result}"
            );
        }
        let result = verdict(
            &home,
            "omp",
            "grep",
            json!({"path": path, "pattern": "notes"}),
        );
        assert_eq!(result, "block / native_missing_path", "omp grep {path}");
    }
}

#[test]
fn a_missing_folder_beside_the_workspace_is_allowed_as_the_shell_allows_it() {
    // `grep -rn notes ~/elsewhere/missing` is already allowed: a missing
    // folder only prints an error wherever a listing of it may be named.
    let home = home();
    for path in [
        home.home
            .join("elsewhere/missing")
            .to_str()
            .unwrap()
            .to_owned(),
        home.home.join("missing").to_str().unwrap().to_owned(),
    ] {
        for (harness, tool, input) in searches(&path) {
            let result = verdict(&home, harness, tool, input.clone());
            assert!(
                result.starts_with("allow "),
                "{harness} {tool} {input} => {result}"
            );
        }
    }
}

#[test]
fn a_missing_credential_folder_keeps_its_review() {
    let home = home();
    let project = home.home.join("project");
    for path in [
        // The answer to a probe for a credential store is the account it keeps.
        home.home.join(".aws/sso").to_str().unwrap().to_owned(),
        home.home.join(".ssh").to_str().unwrap().to_owned(),
        project.join(".ssh/keys").to_str().unwrap().to_owned(),
        project.join("secrets/prod").to_str().unwrap().to_owned(),
    ] {
        for (harness, tool, input) in searches(&path) {
            let result = verdict(&home, harness, tool, input.clone());
            assert!(
                !result.starts_with("allow "),
                "{harness} {tool} {input} => {result}"
            );
        }
    }
}

#[test]
fn a_tilde_or_climbing_path_is_left_to_the_directory_proofs() {
    // Claude Code and Qoder pass `~` through as a literal folder name, so the
    // missing-folder screen does not guess what it names. A name that climbs
    // with `..` is left to the directory proofs as well.
    let home = home();
    for path in ["~/missing", "../elsewhere/missing", "scripts/../../missing"] {
        for (harness, tool, input) in searches(path) {
            if harness == "omp" {
                continue;
            }
            let result = verdict(&home, harness, tool, input.clone());
            assert!(
                !result.starts_with("allow "),
                "{harness} {tool} {input} => {result}"
            );
        }
    }
}
