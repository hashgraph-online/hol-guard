//! A shell call with an empty command runs nothing, and `rg --files` widened
//! to hidden or ignored names lists what `find` already lists. Both used to
//! stop the agent: the first as a malformed payload, the second for review.
#![cfg(unix)]
use crate::git_helper_fixture as fixture;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

struct Workspace(PathBuf);

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn workspace(label: &str) -> Workspace {
    let root = std::env::temp_dir().join(format!(
        "guard-empty-widened-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let project = root.join("project");
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::write(project.join("README.md"), "# demo\n").unwrap();
    std::fs::write(project.join("package.json"), "{}\n").unwrap();
    std::fs::write(project.join(".env"), "PLACEHOLDER=1\n").unwrap();
    std::fs::write(project.join("src/app.ts"), "export {};\n").unwrap();
    Workspace(root.canonicalize().unwrap())
}

fn decide(root: &Path, harness: &str, input: Value) -> (String, String) {
    let result = fixture::evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": input}),
        None,
        None,
        root.to_str(),
        root.join("project").to_str(),
    );
    let value = serde_json::to_value(&result).unwrap();
    (
        value["decision"].as_str().unwrap_or_default().to_owned(),
        value["reason_code"].as_str().unwrap_or_default().to_owned(),
    )
}

#[test]
fn an_empty_shell_command_runs_nothing_and_is_allowed() {
    let root = workspace("empty");
    for harness in ["omp", "claude-code"] {
        for input in [
            json!({"command": ""}),
            json!({"command": "   "}),
            json!({"command": "", "timeout": 5, "description": "wait"}),
        ] {
            assert_eq!(
                decide(&root.0, harness, input.clone()),
                ("allow".to_owned(), "native_empty_command".to_owned()),
                "{harness} {input}"
            );
        }
    }
}

#[test]
fn an_empty_command_beside_an_unknown_field_keeps_its_verdict() {
    let root = workspace("empty-extra");
    for harness in ["omp", "claude-code"] {
        let (decision, reason) = decide(
            &root.0,
            harness,
            json!({"command": "", "script": "touch marker"}),
        );
        assert_ne!(decision, "allow", "{harness}");
        assert_ne!(reason, "native_empty_command", "{harness}");
    }
}

#[test]
fn a_command_of_non_shell_whitespace_is_not_empty() {
    let root = workspace("unicode-blank");
    for harness in ["omp", "claude-code"] {
        for command in ["\u{a0}", "\u{2003}", "\r", " \u{a0} "] {
            let (decision, reason) = decide(&root.0, harness, json!({"command": command}));
            assert_ne!(reason, "native_empty_command", "{harness} {command:?}");
            assert_ne!(decision, "allow", "{harness} {command:?}");
        }
    }
}

#[test]
fn a_widened_names_only_rg_listing_inside_the_cwd_is_allowed() {
    let root = workspace("widened");
    for harness in ["omp", "claude-code"] {
        for command in [
            "rg --files -g '*'",
            "rg --files --hidden",
            "rg -uu --files src",
            "rg --files -g 'package.json' -g 'AGENTS.md' -g 'README*' -g '*' | head -80",
            "printf '%s\\n' '--- project config ---'; rg --files -g 'package.json' -g 'AGENTS.md' -g 'README*' -g '*' | head -80; printf '%s\\n' '...'",
        ] {
            let (decision, _) = decide(&root.0, harness, json!({"command": command}));
            assert_eq!(decision, "allow", "{harness}: {command}");
        }
    }
}

#[test]
fn widened_rg_walks_that_read_contents_or_follow_links_stay_reviewed() {
    let root = workspace("widened-negative");
    for harness in ["omp", "claude-code"] {
        for command in [
            "rg -g '*' PLACEHOLDER",
            "rg --hidden PLACEHOLDER",
            "rg --files --follow -g '*'",
            "rg --files --hidden --pre ./filter",
            // ripgrep runs the last mode option, so these search contents.
            "rg --files --hidden --json -e PLACEHOLDER",
            "rg --files --hidden --count PLACEHOLDER",
            "rg --files --hidden -l PLACEHOLDER",
            "rg --files --hidden -c PLACEHOLDER",
            "rg --files -g '*' --files-with-matches PLACEHOLDER",
            "rg -uu --files -e PLACEHOLDER",
            "rg -uu --files --json",
            "rg --files --hidden -lc PLACEHOLDER",
            "rg --files --hidden --files=x",
            "rg --files -g '*' --hidden ~/.ssh",
            "rg --files -g '*' ~",
            "rg --files --hidden ..",
            "rg --files --hidden \"$HOME\"",
        ] {
            let (decision, _) = decide(&root.0, harness, json!({"command": command}));
            assert_ne!(decision, "allow", "{harness}: {command}");
        }
    }
}
