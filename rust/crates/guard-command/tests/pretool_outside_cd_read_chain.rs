//! Read chains that change directory more than once into a checkout outside
//! the session's folder, for example
//! `cd <sibling>/tool; cd .. && git status --short`.

use crate::git_helper_fixture as fixture;
use crate::plain_paths;
use fixture::FixtureCleanup;
use serde_json::json;
use std::path::{Path, PathBuf};

fn git(home: &Path, directory: &Path, arguments: &[&str]) {
    let mut command = std::process::Command::new("git");
    for name in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_NAMESPACE",
    ] {
        command.env_remove(name);
    }
    let status = command
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Guard Fixture")
        .env("GIT_AUTHOR_EMAIL", "guard-fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Guard Fixture")
        .env("GIT_COMMITTER_EMAIL", "guard-fixture@example.invalid")
        .arg("-C")
        .arg(directory)
        .args(arguments)
        .status()
        .unwrap();
    assert!(status.success(), "git {arguments:?}");
}

fn repo(root: &Path, path: &Path) {
    git(
        root,
        root,
        &["init", "--quiet", "-b", "main", path.to_str().unwrap()],
    );
    std::fs::create_dir_all(path.join("tool/src")).unwrap();
    std::fs::write(path.join("tool/src/lib.rs"), "pub fn a() {}\n").unwrap();
    std::fs::write(path.join(".gitignore"), ".env\n").unwrap();
    git(root, path, &["add", "-A"]);
    git(root, path, &["commit", "--quiet", "-m", "fixture"]);
    std::fs::write(path.join("tool/src/lib.rs"), "pub fn a() { }\n").unwrap();
    std::fs::write(path.join(".env"), "SERVICE_API_TOKEN=placeholder\n").unwrap();
}

/// `root/session` is the session's checkout and `root/sibling` another one.
/// The root sits outside the per-user temporary directory, whose system root
/// would make every read below review for an unrelated reason.
fn checkouts(label: &str) -> (PathBuf, PathBuf, PathBuf, FixtureCleanup) {
    let base = if cfg!(target_os = "macos") {
        PathBuf::from("/tmp")
    } else {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target")
    };
    std::fs::create_dir_all(&base).unwrap();
    let root = plain_paths::canonicalize(base)
        .unwrap()
        .join(format!("guard-outside-cd-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    repo(&root, &root.join("session"));
    repo(&root, &root.join("sibling"));
    let root = fixture::canonical_spelling(&root);
    let session = root.join("session");
    let sibling = root.join("sibling");
    (root.clone(), session, sibling, FixtureCleanup(root))
}

fn decide(
    root: &Path,
    cwd: &Path,
    harness: &str,
    command: &str,
) -> guard_contracts::PreToolResultV1 {
    fixture::evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name":"Bash", "tool_input":{"command":command}}),
        None,
        None,
        root.to_str(),
        cwd.to_str(),
    )
}

/// Quote a fixture path as one shell word, including spaces and apostrophes.
fn quoted_path(path: &Path) -> String {
    format!("'{}'", fixture::shell_word(path).replace('\'', "'\\''"))
}

#[test]
fn a_read_chain_that_changes_directory_twice_outside_the_session_is_allowed() {
    let (root, session, sibling, _cleanup) = checkouts("allow");
    let s = quoted_path(&sibling);
    let tool = quoted_path(&sibling.join("tool"));
    let commands = [
        format!("cd {tool}; cd {s} && git status --short"),
        format!("cd {tool}; cd .. && git status --short"),
        format!("cd {tool} && ls; cd .. && git log --oneline -1"),
        format!("cd {tool} && cat src/lib.rs; cd .. && git diff --stat"),
        // A pipeline after the second change of directory.
        format!("cd {tool}; cd {s}; git status --short | head -5"),
        format!("cd {tool}; cat src/lib.rs; cd {s}; git log --oneline -3 | cat"),
        format!("cd {tool}; cat src/lib.rs | head -3; cd ..; cat tool/src/lib.rs | grep pub"),
        format!("cat tool/src/lib.rs; cd {tool}; cd .. && cat .gitignore | tail -2"),
    ];
    for harness in ["claude-code", "codex"] {
        for command in &commands {
            let result = decide(&root, &session, harness, command);
            assert_eq!(
                (result.minimum_action.as_str(), result.reason_code.as_str()),
                ("allow", "native_exact_safe_command"),
                "{harness}: {command}"
            );
        }
    }
}

#[test]
fn a_directory_walk_still_reviews_what_it_cannot_prove() {
    let (root, session, sibling, _cleanup) = checkouts("review");
    let s = quoted_path(&sibling);
    let tool = quoted_path(&sibling.join("tool"));
    let commands = [
        // A write once the walk is outside the session's folder.
        format!("cd {tool}; cd .. && touch notes.txt"),
        format!("cd {tool}; cd .. && git status --short > status.txt"),
        // A credential file read in a directory the walk entered.
        format!("cd {tool}; cd .. && cat .env"),
        // A read in a system directory the walk passed through.
        format!("cd /etc && ls; cd {s} && git status --short"),
        // Moves the walk does not model.
        format!("cd {tool}; cd - && git status --short"),
        format!("cd {tool}; pushd .. && git status --short"),
        format!("cd {tool}; cd $(echo ..) && git status --short"),
        // The same credential, system-directory and write steps, piped.
        format!("cd {tool}; cd {s}; cat .env | head -1"),
        format!("cd {tool}; cd {s}; cat tool/src/lib.rs | tee notes.txt"),
        format!("cd {tool}; cd {s}; cat tool/src/lib.rs | sh"),
        format!("cd {tool}; cd /etc; cat passwd | head -1"),
        // A piped `cd` moves only its own stage.
        format!("cd {tool}; cd .. | cat; git status --short | head -1"),
        format!("cd {tool}; ls | cd ..; git status --short | head -1"),
        // A background step runs beside the rest.
        format!("cd {tool} & cd .. && git status --short"),
    ];
    for command in &commands {
        let result = decide(&root, &session, "claude-code", command);
        assert_ne!(result.minimum_action, "allow", "{command}");
    }
}

/// A checkout's `core.fsmonitor` names a program Git starts. It is looked for
/// in the checkout the chain enters, not only where the command started.
#[test]
fn a_git_step_keeps_its_review_where_the_entered_checkout_configures_a_helper() {
    let (root, session, sibling, _cleanup) = checkouts("helper");
    let s = quoted_path(&sibling);
    let tool = quoted_path(&sibling.join("tool"));
    git(
        &root,
        &sibling,
        &["config", "core.fsmonitor", "./tool/watch.sh"],
    );
    for command in [
        format!("cd {tool}; ls && cd {s} && git apply --check fix.patch"),
        format!("cd {tool}; ls && cd {s} && cat fix.patch | git apply --check"),
        format!("cd {tool}; cd {s}; cat fix.patch | git apply --check"),
        format!("cd {tool}; cd {s}; git status --short | head -5"),
        format!("cd {tool}; ls && cd {s} && git diff | head -5"),
    ] {
        let result = decide(&root, &session, "claude-code", &command);
        assert_ne!(result.minimum_action, "allow", "{command}");
    }
}
