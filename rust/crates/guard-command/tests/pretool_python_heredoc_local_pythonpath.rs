//! A Python program fed on standard input behind a `PYTHONPATH` that names
//! workspace directories.
//!
//! `PYTHONPATH=src python3 -c 'import pkg'` already runs in the workspace
//! sandbox, and so does a fed program that adds `src` with
//! `sys.path.insert`. The same program fed with `PYTHONPATH=src python3 -
//! <<'EOF'` was held for review, so agents had to rewrite a working probe.
//! A relative setting inside the workspace now gets the same verdict; an
//! absolute, home or climbing one keeps its review.

use crate::git_helper_fixture as fixture;
use fixture::FixtureCleanup;
use serde_json::json;
use std::path::{Path, PathBuf};

const CONTAINED: (&str, &str) = ("sandbox-required", "native_workspace_containment_required");

fn checkout(label: &str) -> (PathBuf, FixtureCleanup) {
    let root = std::env::temp_dir().join(format!(
        "guard-python-heredoc-local-pythonpath-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let project = root.join("project");
    std::fs::create_dir_all(project.join("src/pkg")).unwrap();
    std::fs::write(project.join("src/pkg/__init__.py"), "X = 1\n").unwrap();
    fixture::git(&root, &project, &["init", "--quiet", "-b", "main"]);
    let root = fixture::canonical_spelling(&root);
    (root.clone(), FixtureCleanup(root))
}

fn outcome(root: &Path, command: &str) -> (String, String) {
    let result = fixture::evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name":"Bash","tool_input":{"command":command}}),
        Some(&fixture::local_admin_controls(Vec::new())),
        None,
        root.to_str(),
        root.join("project").to_str(),
    );
    (result.minimum_action, result.reason_code)
}

#[test]
fn a_fed_program_behind_a_workspace_pythonpath_runs_in_the_workspace_sandbox() {
    let (root, _cleanup) = checkout("allow");
    for command in [
        "PYTHONPATH=src python3 -c 'import pkg; print(pkg.X)'",
        "PYTHONPATH=src python3 - << 'EOF'\nimport pkg\nprint(pkg.X)\nEOF",
        "PYTHONPATH=src python3 << 'EOF'\nimport pkg\nprint(pkg.X)\nEOF",
        "PYTHONPATH=.:src python3 - <<'PY'\nimport json\nprint(json.dumps(1))\nPY",
    ] {
        let (action, reason) = outcome(&root, command);
        assert_eq!((action.as_str(), reason.as_str()), CONTAINED, "{command}");
    }
}

#[test]
fn a_fed_program_behind_a_pythonpath_outside_the_workspace_keeps_its_review() {
    let (root, _cleanup) = checkout("review");
    for command in [
        "PYTHONPATH=/opt/lib python3 - <<'EOF'\nimport pkg\nEOF",
        "PYTHONPATH=../lib python3 - <<'EOF'\nimport pkg\nEOF",
        "PYTHONPATH=src/../.. python3 - <<'EOF'\nimport pkg\nEOF",
        "PYTHONPATH=~/lib python3 - <<'EOF'\nimport pkg\nEOF",
        "PYTHONPATH=$HOME/lib python3 - <<'EOF'\nimport pkg\nEOF",
        "PYTHONPATH=src python3 - <<'EOF'\nimport urllib.request\nurllib.request.urlopen('https://example.invalid')\nEOF",
    ] {
        let (action, _) = outcome(&root, command);
        assert_ne!(action, "sandbox-required", "{command}");
        assert_ne!(action, "allow", "{command}");
    }
}
