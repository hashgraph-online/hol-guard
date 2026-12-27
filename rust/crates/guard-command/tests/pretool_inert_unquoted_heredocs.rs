//! A heredoc whose delimiter is unquoted but whose body holds no `$`,
//! backtick or backslash runs the same bytes as the quoted spelling, so it
//! earns the same verdict. A body the shell could still expand keeps the
//! verdict the unquoted text earns.

use crate::git_helper_fixture as fixture;
use fixture::FixtureCleanup;
use serde_json::json;
use std::path::{Path, PathBuf};

fn checkout(label: &str) -> (PathBuf, FixtureCleanup) {
    let root = std::env::temp_dir().join(format!(
        "guard-inert-unquoted-heredoc-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let project = root.join("project");
    std::fs::create_dir_all(project.join("pkg")).unwrap();
    std::fs::write(project.join("pkg/__init__.py"), "X = 1\n").unwrap();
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
fn an_inert_unquoted_heredoc_earns_the_quoted_verdict() {
    let (root, _cleanup) = checkout("inert");
    for (unquoted, quoted) in [
        ("cat <<EOF\nhi\nEOF", "cat <<'EOF'\nhi\nEOF"),
        (
            "cat <<EOF > notes.txt\nfirst line\nsecond line\nEOF",
            "cat <<'EOF' > notes.txt\nfirst line\nsecond line\nEOF",
        ),
        (
            "python3 - <<PY\nprint(1)\nPY",
            "python3 - <<'PY'\nprint(1)\nPY",
        ),
        (
            "python3 - <<PY\nimport json\nimport pkg\nprint(json.dumps({'x': pkg.X}))\nPY",
            "python3 - <<'PY'\nimport json\nimport pkg\nprint(json.dumps({'x': pkg.X}))\nPY",
        ),
    ] {
        let expected = outcome(&root, quoted);
        assert!(
            matches!(expected.0.as_str(), "allow" | "sandbox-required"),
            "{quoted}: {expected:?}"
        );
        let bare = outcome(&root, unquoted);
        // The Windows sandbox reads fewer heredocs, so the unquoted one may
        // keep its review there. It never earns more than the quoted one.
        assert!(
            bare == expected || (cfg!(windows) && bare.0 == "review"),
            "{unquoted}: {bare:?}, quoted {expected:?}"
        );
    }
}

#[test]
fn an_unquoted_heredoc_the_shell_expands_keeps_its_verdict() {
    let (root, _cleanup) = checkout("expands");
    for command in [
        "cat <<EOF > notes.txt\n$(cat ~/.ssh/id_rsa)\nEOF",
        "cat <<EOF > notes.txt\n`cat ~/.aws/credentials`\nEOF",
        "python3 - <<PY\nprint(open('$HOME/.ssh/id_rsa').read())\nPY",
    ] {
        let (action, reason) = outcome(&root, command);
        assert!(
            !matches!(action.as_str(), "allow" | "sandbox-required"),
            "{command}: {action} {reason}"
        );
    }
}
