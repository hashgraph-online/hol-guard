#![cfg(unix)]

use crate::git_helper_fixture as fixture;

use fixture::{evaluate_with_node, git_github_controls, FixtureCleanup};
use serde_json::json;

fn evaluate(root: &std::path::Path, command: &str) -> guard_contracts::PreToolResultV1 {
    evaluate_with_node(
        "zcode",
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&git_github_controls("default", "default")),
        root,
        root.join("project").to_str(),
    )
}

#[test]
fn a_trailing_operator_is_named_instead_of_the_extension_controls() {
    let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "guard-trailing-operator-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    std::fs::create_dir_all(root.join("project")).unwrap();
    let _cleanup = FixtureCleanup(root.clone());

    for (command, operator) in [("git diff --check &&", "&&"), ("git status --short |", "|")] {
        let result = evaluate(&root, command);
        assert_ne!(result.minimum_action, "allow", "{command}");
        assert!(
            result.reason.contains(&format!(
                "it ends with `{operator}` and no command after it"
            )),
            "{command}: {}",
            result.reason
        );
    }
}
