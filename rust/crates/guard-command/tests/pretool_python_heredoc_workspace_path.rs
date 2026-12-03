//! A Python program fed on standard input that names the workspace by its
//! absolute path.
//!
//! `sys.path.insert(0, 'src')` already runs in the workspace sandbox. Agents
//! as often write the checkout's absolute path instead
//! (`sys.path.insert(0, '/work/app/src')`), which names the same files, and
//! that spelling was held for review as a path outside the workspace. The
//! sandbox's roots are the workspace either way, so the two spellings now get
//! the same verdict. A path that only starts like the workspace, climbs out
//! of it or reaches into its `.git` directory keeps its review.

use crate::git_helper_fixture as fixture;
use fixture::FixtureCleanup;
use serde_json::json;
use std::path::{Path, PathBuf};

const CONTAINED: (&str, &str) = ("sandbox-required", "native_workspace_containment_required");

fn checkout(label: &str) -> (PathBuf, FixtureCleanup) {
    let root = std::env::temp_dir().join(format!(
        "guard-python-heredoc-workspace-path-{label}-{}",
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
fn a_probe_naming_the_workspace_by_its_absolute_path_runs_in_the_workspace_sandbox() {
    let (root, _cleanup) = checkout("allow");
    let workspace = root.join("project");
    let workspace = workspace.to_str().unwrap();
    for command in [
        "python3 << 'EOF'\nimport sys\nsys.path.insert(0, 'src')\nimport pkg\nprint(pkg.X)\nEOF"
            .to_owned(),
        format!(
            "python3 << 'EOF'\nimport sys\nsys.path.insert(0, '{workspace}/src')\nimport pkg\nprint(pkg.X)\nEOF"
        ),
        format!(
            "python3 - << 'EOF'\nimport json\nprint(open('{workspace}/src/pkg/__init__.py').read())\nEOF"
        ),
        format!("python3 << 'EOF'\nimport os\nprint(os.listdir('{workspace}'))\nEOF"),
    ] {
        let (action, reason) = outcome(&root, &command);
        assert_eq!((action.as_str(), reason.as_str()), CONTAINED, "{command}");
    }
}

#[test]
fn a_probe_naming_a_path_that_only_starts_like_the_workspace_keeps_its_review() {
    let (root, _cleanup) = checkout("review");
    let workspace = root.join("project");
    let workspace = workspace.to_str().unwrap();
    for command in [
        format!("python3 << 'EOF'\nimport os\nprint(os.listdir('{workspace}/..'))\nEOF"),
        format!("python3 << 'EOF'\nimport os\nprint(os.listdir('{workspace}/../..'))\nEOF"),
        format!(
            "python3 << 'EOF'\nimport json\nprint(open('{workspace}/.git/config').read())\nEOF"
        ),
        format!("python3 << 'EOF'\nimport os\nprint(os.listdir('{workspace}-old/src'))\nEOF"),
        format!("python3 << 'EOF'\nimport os\nprint(os.listdir('{workspace}x'))\nEOF"),
        format!("python3 << 'EOF'\nimport os\nprint(os.listdir('/other{workspace}'))\nEOF"),
    ] {
        let (action, reason) = outcome(&root, &command);
        assert_eq!(action, "review", "{command}: {reason}");
    }
}
