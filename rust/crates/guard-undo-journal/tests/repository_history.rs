//! GSB-T131: history a repository command destroys comes back on restore.
//!
//! The journal keeps `.git` like any other directory, so a deleted branch,
//! an expired reflog, a dropped stash and the object files a prune removes
//! are all kept before the change and restored with it.
#![cfg(unix)]

use std::fs;
use std::path::Path;
use std::process::Command;

use guard_undo_journal::record::Origin;
use guard_undo_journal::restore::{restore, Selection};
use guard_undo_journal::snapshot::Snapshot;
use guard_undo_journal::store::Journal;
use guard_undo_journal::Budget;

/// Environment that would point Git at a repository other than the fixture.
const SELECTORS: [&str; 7] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
];

/// Every Git call the test makes, bound to the fixture: inherited repository
/// and index selectors are cleared, so a call can only reach `root`.
fn git_command(root: &Path, args: &[&str]) -> Command {
    let mut command = Command::new("git");
    command
        .args([
            "-c",
            "user.name=Example",
            "-c",
            "user.email=example@example.invalid",
        ])
        .args([
            "-c",
            "init.defaultBranch=main",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(root)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CEILING_DIRECTORIES", root.parent().unwrap_or(root));
    for name in SELECTORS {
        command.env_remove(name);
    }
    command
}

fn git(root: &Path, args: &[&str]) -> String {
    let output = git_command(root, args).output().expect("git runs");
    assert!(output.status.success(), "git {args:?} failed");
    String::from_utf8(output.stdout).unwrap()
}

fn repository() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let path = root.path();
    git(path, &["init", "-q"]);
    let git_dir = git(path, &["rev-parse", "--absolute-git-dir"]);
    assert_eq!(
        Path::new(git_dir.trim()),
        fs::canonicalize(path.join(".git")).unwrap(),
        "every Git call reaches the fixture's own repository"
    );
    fs::write(path.join("notes.txt"), "first\n").unwrap();
    git(path, &["add", "notes.txt"]);
    git(path, &["commit", "-q", "-m", "first"]);
    git(path, &["branch", "topic"]);
    fs::write(path.join("notes.txt"), "draft\n").unwrap();
    git(path, &["stash", "-q"]);
    root
}

#[test]
fn destroyed_history_is_restored() {
    let home = tempfile::tempdir().unwrap();
    let root = repository();
    let path = root.path();
    let topic = git(path, &["rev-parse", "topic"]);
    let stash = git(path, &["rev-parse", "stash@{0}"]);

    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("history", path, Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    git(path, &["branch", "-D", "-q", "topic"]);
    git(path, &["stash", "clear"]);
    git(path, &["reflog", "expire", "--expire=now", "--all"]);
    git(path, &["gc", "-q", "--prune=now"]);
    let pruned = git_command(path, &["cat-file", "-e", stash.trim()])
        .status()
        .unwrap();
    assert!(!pruned.success(), "the prune removed the stash commit");
    snapshot.settle().unwrap().expect("the change is kept");

    let session = Journal::session_digest("history");
    restore(&journal, &Selection::Session(session), Budget::default()).unwrap();
    assert_eq!(git(path, &["rev-parse", "topic"]), topic);
    assert_eq!(git(path, &["rev-parse", "stash@{0}"]), stash);
    git(path, &["cat-file", "-e", stash.trim()]);
    git(path, &["fsck", "--no-progress"]);
}
