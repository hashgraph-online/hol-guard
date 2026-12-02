//! A `git remote` listing in front of a script run.
//!
//! Agents check which remote a checkout tracks before they try something in
//! Python: `git remote -v; python - <<'PY' ...`. The listing only prints the
//! repository configuration, so the command runs in the workspace sandbox
//! like the script alone does. A `git remote` spelling that contacts the
//! remote keeps the review it had.
#![cfg(unix)]
use crate::git_helper_fixture as fixture;
use fixture::*;
use serde_json::json;

const CONTAINED: &str = "native_workspace_containment_required";

fn verdict(home: &std::path::Path, cwd: &std::path::Path, command: &str) -> (String, String) {
    let controls = local_admin_controls(Vec::new());
    let result = evaluate_pre_tool_envelope_with_context(
        "codex",
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&controls),
        None,
        home.to_str(),
        cwd.to_str(),
    );
    (result.minimum_action, result.reason_code)
}

#[test]
fn a_remote_listing_beside_a_script_runs_in_the_sandbox() {
    if !guard_command::pretool::workspace_sandbox_available() {
        return;
    }
    let root = std::env::temp_dir().join(format!("guard remote listing {}", std::process::id()));
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let repository = root.join("repository");
    for directory in [&home, &repository] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let home = home.canonicalize().unwrap();
    let repository = repository.canonicalize().unwrap();
    git(&home, &repository, &["init", "--quiet"]);
    git(
        &home,
        &repository,
        &["remote", "add", "origin", "https://example.test/demo.git"],
    );
    std::fs::write(repository.join("wrap.py"), "def wrap(s):\n    return s\n").unwrap();

    let script =
        "python - <<'PY'\nimport textwrap\nprint(textwrap.wrap('foo-bar-baz', width=7))\nPY";
    for listing in [
        "git remote -v",
        "git remote",
        "git remote get-url origin",
        "git log --oneline -3 -- wrap.py; git remote -v",
    ] {
        let command = format!("{listing}; {script}");
        assert_eq!(
            verdict(&home, &repository, &command),
            ("sandbox-required".to_owned(), CONTAINED.to_owned()),
            "{command}"
        );
    }
    for remote in [
        "git remote update",
        "git remote show origin",
        "git remote prune origin",
    ] {
        let command = format!("{remote}; {script}");
        assert_ne!(
            verdict(&home, &repository, &command).1,
            CONTAINED,
            "{command}"
        );
    }
}
