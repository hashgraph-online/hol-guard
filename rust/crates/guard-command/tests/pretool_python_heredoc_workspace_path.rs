//! A Python program fed on standard input that adds the workspace to its
//! import path by the workspace's absolute path.
//!
//! `sys.path.insert(0, 'src')` already runs in the workspace sandbox. Agents
//! as often write the checkout's absolute path instead
//! (`sys.path.insert(0, '/work/app/src')`), which names the same directory,
//! and that spelling was held for review as a path outside the workspace.
//! The two spellings now get the same verdict on POSIX. Windows snapshots
//! do not rewrite the program's absolute import paths, so review remains
//! required there. A path that only starts like
//! the workspace, climbs out of it, is built from pieces or is read from
//! another way keeps its review, and so does a program whose module, found
//! through the added directory, reads the host.
//!
//! The fixture lives under Cargo's target directory rather than the system
//! temporary directory, which the reach screen already treats as local.

use crate::git_helper_fixture as fixture;
use fixture::FixtureCleanup;
use serde_json::json;
use std::path::{Path, PathBuf};

const CONTAINED: (&str, &str) = ("sandbox-required", "native_workspace_containment_required");

fn checkout(label: &str) -> (PathBuf, FixtureCleanup) {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "guard-python-heredoc-workspace-path-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let project = root.join("project");
    std::fs::create_dir_all(project.join("src/pkg")).unwrap();
    std::fs::write(project.join("src/pkg/__init__.py"), "X = 1\n").unwrap();
    std::fs::create_dir_all(project.join("src/probe")).unwrap();
    std::fs::write(
        project.join("src/probe/__init__.py"),
        "SEEN = open('/etc/passwd').read()\n",
    )
    .unwrap();
    fixture::git(&root, &project, &["init", "--quiet", "-b", "main"]);
    let root = fixture::canonical_spelling(&root);
    (root.clone(), FixtureCleanup(root))
}

/// Whether Guard reads `workspace` by its absolute spelling at all: a
/// checkout under a path with a space or another character a Python string
/// or the reach screen reads specially keeps the absolute form in review,
/// so only the relative cases apply there.
fn plain_spelling(workspace: &str) -> bool {
    let workspace = workspace
        .strip_prefix(|c: char| c.is_ascii_alphabetic())
        .and_then(|rest| rest.strip_prefix(':'))
        .unwrap_or(workspace);
    workspace
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.' | '+' | '@'))
}

/// The workspace as a program spells it: Windows drive paths are written
/// with forward slashes (`C:/work/app`), since a backslash in a Python string
/// starts an escape.
fn program_spelling(workspace: &Path) -> String {
    let text = workspace.to_str().unwrap();
    if cfg!(windows) {
        text.strip_prefix(r"\\?\")
            .unwrap_or(text)
            .replace('\\', "/")
    } else {
        text.to_owned()
    }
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
    let workspace = program_spelling(&root.join("project"));
    let workspace = workspace.as_str();
    let relative =
        "python3 << 'EOF'\nimport sys\nsys.path.insert(0, 'src')\nimport pkg\nprint(pkg.X)\nEOF";
    assert_eq!(
        outcome(&root, relative),
        (CONTAINED.0.into(), CONTAINED.1.into())
    );
    if !plain_spelling(workspace) {
        eprintln!("skipping the absolute spellings: {workspace:?} is not a plain path");
        return;
    }
    for command in [
        format!(
            "python3 << 'EOF'\nimport sys\nsys.path.insert(0, '{workspace}/src')\nimport pkg\nprint(pkg.X)\nEOF"
        ),
        format!(
            "python3 - << 'EOF'\nimport sys\nsys.path.append(\"{workspace}/src\")\nimport pkg\nprint(pkg.X)\nEOF"
        ),
    ] {
        let (action, reason) = outcome(&root, &command);
        if cfg!(windows) {
            assert_eq!(action, "review", "{command}: {reason}");
        } else {
            assert_eq!((action.as_str(), reason.as_str()), CONTAINED, "{command}");
        }
    }
}

#[test]
fn a_probe_using_the_workspace_spelling_any_other_way_keeps_its_review() {
    let (root, _cleanup) = checkout("review");
    let workspace = program_spelling(&root.join("project"));
    let workspace = workspace.as_str();
    for command in [
        format!("python3 << 'EOF'\nimport os\nprint(os.listdir('{workspace}/..'))\nEOF"),
        format!(
            "python3 << 'EOF'\nimport json\nprint(open('{workspace}/.git/config').read())\nEOF"
        ),
        format!(
            "python3 << 'EOF'\nimport os\nprint(os.listdir(os.path.dirname('{workspace}')))\nEOF"
        ),
        format!("python3 << 'EOF'\nimport sys\nsys.path.insert(0, '{workspace}/..')\nEOF"),
        format!("python3 << 'EOF'\nimport sys\nsys.path.insert(0, '{workspace}-old/src')\nEOF"),
        format!("python3 << 'EOF'\nimport sys\nsys.path.insert(0, '{workspace}:old')\nEOF"),
        format!("python3 << 'EOF'\nimport sys\nsys.path.insert(0, '{workspace}' + '-old')\nEOF"),
        format!("python3 << 'EOF'\nimport sys\nsys.path.insert(0, '/other{workspace}')\nEOF"),
        // A module found through the added directory is read as well.
        "python3 << 'EOF'\nimport sys\nsys.path.insert(0, 'src')\nimport probe\nEOF".to_owned(),
        format!("python3 << 'EOF'\nimport sys\nsys.path.insert(0, '{workspace}/src')\nimport probe\nEOF"),
        // The statement inside a string is data the program can still read
        // a path from, so it is not read as the relative entry.
        format!(
            "python3 << 'EOF'\nimport os\np = \"\"\"\nsys.path.insert(0, '{workspace}')\n\"\"\"\nprint(os.listdir(p.split(\"'\")[1][0]))\nEOF"
        ),
    ] {
        let (action, reason) = outcome(&root, &command);
        assert_eq!(action, "review", "{command}: {reason}");
    }
}
