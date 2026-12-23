use std::fs;

use guard_undo_journal::capture::{keep_metadata, keep_named, Depth, Named};
use guard_undo_journal::Budget;

use super::*;

fn named(path: &str) -> Named {
    Named {
        path: path.as_bytes().to_vec(),
        depth: Depth::Entry,
    }
}

/// Journals one contained call that is about to change `paths` under `root`.
fn journal_call(home: &Path, session: &str, root: &Path, paths: &[&str], metadata: bool) {
    let journal = Journal::open(home).unwrap();
    let mut writer = journal.begin(session, root, Origin::Run).unwrap();
    let named: Vec<Named> = paths.iter().map(|path| named(path)).collect();
    if metadata {
        keep_metadata(&mut writer, &named, Budget::default()).unwrap();
    } else {
        keep_named(&mut writer, &named, Budget::default()).unwrap();
    }
    writer.commit().unwrap();
}

#[test]
fn each_call_counts_its_paths_by_class_and_names_none() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    fs::write(workspace.path().join("AGENTS.md"), "old rules").unwrap();
    fs::create_dir_all(workspace.path().join(".claude")).unwrap();
    fs::create_dir_all(workspace.path().join("src")).unwrap();
    fs::write(workspace.path().join("src/lib.txt"), "old").unwrap();
    journal_call(
        home.path(),
        "session-a",
        workspace.path(),
        &[
            "AGENTS.md",
            ".claude/settings.json",
            "src/lib.txt",
            "src/new.txt",
        ],
        false,
    );

    let changes = by_session(home.path());
    let session = &changes[&digest("session-a")];
    assert_eq!(session["calls"], 1);
    assert_eq!(session["paths"]["harness_configuration"]["created"], 1);
    assert_eq!(session["paths"]["harness_configuration"]["replaced"], 1);
    assert_eq!(session["paths"]["workspace"]["created"], 1);
    assert_eq!(session["paths"]["workspace"]["replaced"], 1);
    assert_eq!(session["created"], 2);
    assert_eq!(session["replaced"], 2);
    assert_eq!(session["unlisted"], 0);
    assert_eq!(session["listed"].as_array().unwrap().len(), 1);
    assert_eq!(session["last_at"], session["listed"][0]["at"]);
    assert!(session["last_at"].as_u64().unwrap() > 0);
    let text = session.to_string();
    for name in ["AGENTS", "claude", "settings", "lib.txt", "new.txt"] {
        assert!(!text.contains(name), "the summary named a path: {text}");
    }
}

#[test]
fn git_metadata_is_its_own_class() {
    let home = tempfile::tempdir().unwrap();
    let git = tempfile::tempdir().unwrap();
    fs::write(git.path().join("HEAD"), "ref: refs/heads/main\n").unwrap();
    journal_call(home.path(), "session-b", git.path(), &["HEAD"], true);

    let changes = by_session(home.path());
    assert_eq!(
        changes[&digest("session-b")]["paths"]["repository_metadata"]["replaced"],
        1
    );
}

#[test]
fn no_journal_reads_as_no_changes_and_creates_none() {
    let home = tempfile::tempdir().unwrap();
    assert!(by_session(home.path()).is_empty());
    assert!(!home.path().join("journal").exists());
}

#[test]
fn git_metadata_inside_a_workspace_record_is_its_own_class() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    fs::create_dir_all(workspace.path().join(".git")).unwrap();
    fs::write(workspace.path().join(".git/index"), "old").unwrap();
    journal_call(
        home.path(),
        "session-c",
        workspace.path(),
        &[".git/index"],
        false,
    );

    let changes = by_session(home.path());
    let paths = &changes[&digest("session-c")]["paths"];
    assert_eq!(paths["repository_metadata"]["replaced"], 1);
    assert!(paths.get("workspace").is_none());
}

#[test]
fn the_records_of_one_call_count_as_one_call() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let git = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    for (root, path, metadata) in [
        (workspace.path(), "new.txt", false),
        (git.path(), "HEAD", true),
    ] {
        let mut writer = journal.begin("session-d", root, Origin::Run).unwrap();
        writer.set_group("group-1");
        if metadata {
            keep_metadata(&mut writer, &[named(path)], Budget::default()).unwrap();
        } else {
            keep_named(&mut writer, &[named(path)], Budget::default()).unwrap();
        }
        writer.commit().unwrap();
    }

    let session = &by_session(home.path())[&digest("session-d")];
    assert_eq!(session["calls"], 1);
    assert_eq!(session["listed"].as_array().unwrap().len(), 1);
    assert_eq!(session["paths"]["workspace"]["created"], 1);
}

#[test]
fn a_snapshot_published_before_its_run_is_unsettled_not_changed() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    fs::write(workspace.path().join("kept.txt"), "old").unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal
        .begin("session-e", workspace.path(), Origin::Run)
        .unwrap();
    keep_named(&mut writer, &[named("kept.txt")], Budget::default()).unwrap();
    writer.publish().unwrap();

    let session = &by_session(home.path())[&digest("session-e")];
    assert_eq!(session["calls"], 1);
    assert_eq!(session["unsettled"], 1);
    assert_eq!(session["replaced"], 0);
    drop(writer);
}
