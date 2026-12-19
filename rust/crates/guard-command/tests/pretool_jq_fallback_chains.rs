//! A `jq` filter that tries several fields in turn, as in
//! `(.requests // .items // .pending // .data // [])`, is read like the
//! fields it tries. A side that reaches the environment or more input keeps
//! the review.

use crate::git_helper_fixture::github_controls;
use serde_json::json;
use std::path::{Path, PathBuf};

fn fixture(name: &str) -> PathBuf {
    // Avoid macOS's protected /private/var temporary root.
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-jq-fallback-chains")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("home/project")).unwrap();
    std::fs::write(root.join("home/project/status.json"), "{\"a\":[1]}\n").unwrap();
    std::fs::canonicalize(root).unwrap()
}

fn decision(root: &Path, harness: &str, command: &str) -> String {
    let home = root.join("home");
    let cwd = home.join("project");
    guard_command::pretool::evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&github_controls("enabled")),
        None,
        home.to_str(),
        cwd.to_str(),
    )
    .minimum_action
}

const HARNESSES: [&str; 4] = ["qoder", "omp", "codex", "claude-code"];

#[test]
fn a_long_fallback_chain_reads_like_its_fields() {
    let root = fixture("allowed");
    for command in [
        "gh pr list --json number,title | jq -r '(.items // .data // .results // .entries // []) | .[] | \"\\(.number // \"?\")\\t\\(.title // \"?\")\"' | head -40",
        "cat status.json | jq -r '.version // .release // .tag // .name // \"unknown\"'",
        "jq -r '(.requests // .approvals // .items // .pending // []) | length' status.json",
        "cat status.json | jq -r 'keys'; echo \"=== items ===\"; cat status.json | jq -r '(.a // .b // .c // .d // []) | .[]'",
    ] {
        for harness in HARNESSES {
            assert_eq!(decision(&root, harness, command), "allow", "{harness}: {command}");
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_fallback_that_reaches_outside_the_value_keeps_its_review() {
    let root = fixture("reviewed");
    for command in [
        "cat status.json | jq -r '.a // .b // .c // .d // $ENV.PATH'",
        "cat status.json | jq -r '.a // .b // .c // .d // input'",
        "cat status.json | jq -r '.a // .b // .c // .d // env'",
    ] {
        for harness in HARNESSES {
            assert_ne!(
                decision(&root, harness, command),
                "allow",
                "{harness}: {command}"
            );
        }
    }
}
