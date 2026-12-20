//! A file write through a shell redirect is screened for a spelled-out key the
//! same way a file-tool write is. `cat > SETUP.rst <<'EOF'` used to project to
//! a no-op, and the join read the raw command's literal-secret review as the
//! generic "unparsed command" floor it may drop, so the key reached the file
//! with no review. Each redirect spelling of that write keeps the review, and
//! the same write without a key still allows.
#![cfg(unix)]

use crate::git_helper_fixture as fixture;

use fixture::{evaluate_with_node_and_python, git_github_controls, FixtureCleanup};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const REVIEW: &str = "native_command_review_required";

fn fixture(name: &str) -> (PathBuf, PathBuf, FixtureCleanup) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/redirected-literal-secret-tests")
        .join(format!(
            "{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
    let project = root.join("project");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    std::fs::write(project.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    std::fs::write(project.join("README.md"), "# fixture\n").unwrap();
    let home = root.canonicalize().unwrap();
    let project = project.canonicalize().unwrap();
    (home.clone(), project, FixtureCleanup(home))
}

fn evaluate(home: &Path, project: &Path, command: &str) -> guard_contracts::PreToolResultV1 {
    evaluate_with_node_and_python(
        "codex",
        "PreToolUse",
        &serde_json::json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        Some(&git_github_controls("default", "default")),
        home,
        project.to_str(),
    )
}

/// A generated value that opens nothing, assembled so no scanner reads the
/// source as a key.
fn key() -> String {
    ["h3Wp9", "kTz5"].concat()
}

#[test]
fn a_quoted_heredoc_that_writes_a_key_after_an_api_label_is_reviewed() {
    let (home, project, _cleanup) = fixture("heredoc");
    let key = key();
    for command in [
        format!("cat > SETUP.rst <<'EOF'\nDeveloper API: {key} .\nEOF"),
        format!("cat <<'EOF' > SETUP.rst\nDeveloper API: {key} .\nEOF"),
        format!("cat > SETUP.rst << 'EOF'\nDeveloper API: {key}\nEOF"),
        format!("cat >> SETUP.rst <<\"EOF\"\nDeveloper API: {key}\nEOF"),
        format!("cat > docs/SETUP.rst <<'EOF'\nDeveloper API: {key}\nEOF"),
        format!("tee SETUP.rst <<'EOF'\nDeveloper API: {key}\nEOF"),
        format!("tee SETUP.rst >/dev/null <<'EOF'\nDeveloper API: {key}\nEOF"),
        format!("printf 'Developer API: {key}\\n' > SETUP.rst"),
        format!("echo 'Developer API: {key}' > SETUP.rst"),
        format!("echo \"Developer API: {key}\" >> SETUP.rst"),
    ] {
        let result = evaluate(&home, &project, &command);
        assert_eq!(
            result.minimum_action, "review",
            "{command}: {}",
            result.reason
        );
        assert_eq!(result.reason_code, REVIEW, "{command}");
        assert!(!project.join("SETUP.rst").exists(), "{command}");
    }
}

#[test]
fn the_same_heredoc_write_without_a_key_is_not_held_for_a_secret() {
    let (home, project, _cleanup) = fixture("benign");
    for command in [
        "cat > SETUP.rst <<'EOF'\nDeveloper API: v2 .\nEOF",
        "cat > SETUP.rst <<'EOF'\nDeveloper API: see the docs\nEOF",
    ] {
        let result = evaluate(&home, &project, command);
        assert!(
            !result
                .reason
                .contains("spells out what looks like a real key"),
            "{command}: {}",
            result.reason
        );
        // A plain write proceeds: on the host where its target is proven, or
        // in the workspace sandbox where the platform routes such writes.
        assert!(
            matches!(result.minimum_action.as_str(), "allow" | "sandbox-required"),
            "{command}: {} {}",
            result.minimum_action,
            result.reason
        );
        assert_ne!(result.reason_code, REVIEW, "{command}");
    }
}
