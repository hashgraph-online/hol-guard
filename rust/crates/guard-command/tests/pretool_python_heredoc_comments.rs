//! Comments in a Python program fed on standard input, and in the modules it
//! imports.
//!
//! A comment opens nothing, whatever path it quotes. One triple-quoted
//! string, a brace on the line or a continued line used to keep the comments
//! of the source, so a note such as `# as in "/etc/hosts"` sent the program
//! to review. The code around the comments is judged as before.

use crate::git_helper_fixture as fixture;
use fixture::FixtureCleanup;
use serde_json::json;
use std::path::{Path, PathBuf};

const CONTAINED: (&str, &str) = ("sandbox-required", "native_workspace_containment_required");

fn checkout(label: &str) -> (PathBuf, FixtureCleanup) {
    let root = std::env::temp_dir().join(format!(
        "guard-python-heredoc-comments-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let project = root.join("project");
    std::fs::create_dir_all(project.join("pkg")).unwrap();
    std::fs::write(
        project.join("pkg/__init__.py"),
        "\"\"\"A small table reader.\"\"\"\n\n# one entry per line, as in \"/etc/hosts\"\nX = 1\n",
    )
    .unwrap();
    std::fs::write(
        project.join("pkg/reach.py"),
        "\"\"\"A small table reader. # not a comment\"\"\"\nX = open(\"/etc/hosts\").read()\n",
    )
    .unwrap();
    fixture::git(&root, &project, &["init", "--quiet", "-b", "main"]);
    let root = fixture::canonical_spelling(&root);
    (root.clone(), FixtureCleanup(root))
}

fn outcome(root: &Path, program: &str) -> (String, String) {
    let command = format!("python3 - <<'PY'\n{program}\nPY");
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
fn a_path_in_a_comment_runs_in_the_workspace_sandbox() {
    let (root, _cleanup) = checkout("quiet");
    for program in [
        "rows = \"\"\"host,port\nweb,80\n\"\"\"\n# as in \"/etc/hosts\"\nprint(len(rows))",
        "limits = {'web': 80}  # as in \"/etc/services\"\nprint(limits)",
        "total = 1 + \\\n    2  # not \"/etc/hosts\"\nprint(total)",
        "# don't read '/etc/hosts' here\n'''Notes.'''\nprint(f\"{', '.join('ab')}\")  # nor '../x'",
        "import pkg\nprint(pkg.X)",
    ] {
        let (action, reason) = outcome(&root, program);
        assert_eq!((action.as_str(), reason.as_str()), CONTAINED, "{program}");
    }
}

#[test]
fn a_path_in_the_code_beside_a_comment_keeps_its_review() {
    let (root, _cleanup) = checkout("held");
    for program in [
        "note = \"\"\"a # b\"\"\"; print(open(\"/etc/hosts\").read())",
        "note = \"\"\"a\n# b\"\"\"; print(open(\"/etc/hosts\").read())",
        "note = \"\"\"a\"\"\"\n# b\nprint(open(\"/etc/hosts\").read())",
        "note = '''\\'''#'''; print(open(\"/etc/hosts\").read())",
        "names = {'#': 1}; print(names['#'], open(\"/etc/hosts\").read())",
        "names = {'#': 1}\nprint(f\"{names['#']} # {open('/etc/hosts').read()}\")",
        "names = {'#': 1}\nprint(f'{names['#']}', open('/etc/hosts').read())",
        "x = f\"{(\n0\n)}#\"; import socket",
        "# \"\"\"\nx = f\"{(\n0\n)}#\"; import socket",
        "from pkg import reach\nprint(reach.X)",
    ] {
        let (action, _) = outcome(&root, program);
        assert!(
            action != "allow" && action != "sandbox-required",
            "{program}: {action}"
        );
    }
}
