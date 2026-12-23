//! A contained evaluation or pytest run asked from a folder that only holds
//! checkouts.
//!
//! The sink plans these profiles with the session directory as the sandbox's
//! workspace and refuses one with no project marker, so routing the call there
//! ended in a refusal with nothing to approve. In such a folder the call now
//! takes the general workspace sandbox, which admits any directory that is not
//! a broad or sensitive root, and it still runs read-only from the checkout.

use crate::git_helper_fixture as fixture;
use serde_json::json;
use std::path::{Path, PathBuf};

const RUNS: [(&str, &str); 4] = [
    (
        "python3 -c 'import os; print(os.getpid())'",
        "native_python_eval_readonly_containment_required",
    ),
    (
        "python3 -m unittest -q",
        "native_python_eval_readonly_containment_required",
    ),
    (
        "python3 tests/test_calc.py",
        "native_python_eval_readonly_containment_required",
    ),
    (
        "node -e 'console.log(process.pid)'",
        "native_node_eval_readonly_containment_required",
    ),
];

/// `<root>/code` holds checkouts and no marker of its own;
/// `<root>/code/calc-kit` is a repository with a test module.
fn folder_of_checkouts(label: &str) -> (PathBuf, fixture::FixtureCleanup) {
    let root = std::env::temp_dir().join(format!(
        "guard-unmarked-workspace-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let checkout = root.join("code/calc-kit");
    std::fs::create_dir_all(checkout.join("tests")).unwrap();
    std::fs::write(
        checkout.join("tests/test_calc.py"),
        "import unittest\n\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(1 + 1, 2)\n",
    )
    .unwrap();
    // A loose test folder beside the checkouts, which is not a project root.
    std::fs::create_dir_all(root.join("code/tests")).unwrap();
    std::fs::copy(
        checkout.join("tests/test_calc.py"),
        root.join("code/tests/test_calc.py"),
    )
    .unwrap();
    fixture::git(&root, &checkout, &["init", "--quiet", "-b", "main"]);
    let root = fixture::canonical_spelling(&root);
    (root.clone(), fixture::FixtureCleanup(root))
}

fn outcome(home: &Path, cwd: &Path, command: &str) -> (String, String) {
    // An admitted Node stand-in and the system's Python, so the result measures the route
    // and not where the host happens to install its runtimes.
    let result = fixture::evaluate_with_node_and_python(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name":"Bash","tool_input":{"command":command}}),
        Some(&fixture::local_admin_controls(Vec::new())),
        home,
        cwd.to_str(),
    );
    (result.minimum_action, result.reason_code)
}

fn contained_host() -> bool {
    cfg!(target_os = "macos") || guard_command::pretool::workspace_sandbox_available()
}

#[test]
fn evaluation_in_a_folder_of_checkouts_runs_in_the_workspace_sandbox() {
    let (root, _cleanup) = folder_of_checkouts("folder");
    let folder = root.join("code");
    for (command, reason) in RUNS {
        let (action, reason_code) = outcome(&root, &folder, command);
        assert_ne!(reason_code, reason, "{command}");
        assert_ne!(action, "allow", "{command}");
        if contained_host() {
            assert_eq!(
                (action.as_str(), reason_code.as_str()),
                ("sandbox-required", "native_workspace_containment_required"),
                "{command}"
            );
        }
    }
}

#[test]
fn evaluation_in_the_checkout_still_runs_contained() {
    if !contained_host() {
        return;
    }
    let (root, _cleanup) = folder_of_checkouts("checkout");
    let checkout = root.join("code/calc-kit");
    for (command, reason) in RUNS {
        assert_eq!(
            outcome(&root, &checkout, command),
            ("sandbox-required".to_owned(), reason.to_owned()),
            "{command}"
        );
    }
}

/// The read-only Python profile would refuse this interpreter at launch, after
/// the call was already routed there, so the call is not sent to it.
#[test]
fn a_python_the_profile_cannot_start_is_not_routed_to_it() {
    if !contained_host() {
        return;
    }
    let (root, _cleanup) = folder_of_checkouts("managed");
    let checkout = root.join("code/calc-kit");
    for (command, reason) in RUNS.iter().filter(|(run, _)| run.starts_with("python3")) {
        let result = fixture::evaluate_with_managed_python(
            "claude-code",
            "PreToolUse",
            &json!({"tool_name":"Bash","tool_input":{"command":command}}),
            Some(&fixture::local_admin_controls(Vec::new())),
            &root,
            checkout.to_str(),
        );
        assert_ne!(result.reason_code, *reason, "{command}");
        assert_ne!(result.minimum_action, "allow", "{command}");
    }
}
