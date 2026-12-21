use std::fs;
use std::path::Path;

use super::Snapshot;
use crate::record::{decode, Origin};
use crate::restore::{restore, Selection};
use crate::store::Journal;
use crate::Budget;

fn kept(journal: &Journal, call: &str) -> Vec<String> {
    let (_, record) = journal.find_call(call).unwrap().unwrap();
    let mut paths: Vec<String> = record
        .entries
        .into_iter()
        .map(|kept| String::from_utf8(decode(&kept.path).unwrap()).unwrap())
        .collect();
    paths.sort();
    paths
}

/// A Git directory at `git` with `loose` loose objects in each of 16
/// object directories, a pack, a branch, a remote-tracking ref and their
/// reflogs.
fn repository(git: &Path, loose: usize) {
    for dir in 0..16 {
        let objects = git.join(format!("objects/{dir:x}0"));
        fs::create_dir_all(&objects).unwrap();
        for object in 0..loose {
            fs::write(objects.join(format!("{object:038x}")), "blob").unwrap();
        }
    }
    fs::create_dir_all(git.join("objects/pack")).unwrap();
    fs::create_dir_all(git.join("objects/info")).unwrap();
    fs::write(git.join("objects/pack/pack-0123abcd.pack"), "pack").unwrap();
    fs::write(git.join("objects/pack/pack-0123abcd.idx"), "idx").unwrap();
    for refs in ["refs", "logs/refs"] {
        fs::create_dir_all(git.join(format!("{refs}/heads"))).unwrap();
        fs::create_dir_all(git.join(format!("{refs}/remotes/origin"))).unwrap();
        fs::write(git.join(format!("{refs}/heads/main")), "main\n").unwrap();
        fs::write(git.join(format!("{refs}/remotes/origin/main")), "main\n").unwrap();
    }
    fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
}

fn tight() -> Budget {
    Budget {
        entries: 200,
        ..Budget::default()
    }
}

#[test]
fn a_sealed_snapshot_leaves_the_object_store_out_of_its_budget() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    repository(&root.path().join(".git"), 50);
    fs::write(root.path().join("README.md"), "readme\n").unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    assert!(Snapshot::take(writer, tight()).is_err());
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take_sealed(writer, tight()).unwrap();
    assert!(snapshot
        .marks
        .contains_key(b".git/refs/heads/main".as_slice()));
    assert!(snapshot.marks.contains_key(b".git/objects/info".as_slice()));
    for left_out in [
        ".git/objects/a0",
        ".git/objects/pack/pack-0123abcd.pack",
        ".git/refs/remotes",
        ".git/logs/refs/remotes",
    ] {
        assert!(
            snapshot.excluded.contains(left_out.as_bytes()),
            "{left_out}"
        );
        assert!(
            !snapshot.marks.contains_key(left_out.as_bytes()),
            "{left_out}"
        );
    }
}

#[test]
fn a_sealed_run_that_adds_objects_records_only_the_refs_it_moved() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let git = root.path().join(".git");
    repository(&git, 2);
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take_sealed(writer, Budget::default()).unwrap();
    // A commit and a fetch: new loose objects, a new pack, a moved branch,
    // a new branch and moved remote-tracking refs.
    fs::create_dir(git.join("objects/ff")).unwrap();
    fs::write(git.join("objects/ff/00"), "blob").unwrap();
    fs::write(git.join("objects/a0/11"), "blob").unwrap();
    fs::write(git.join("objects/pack/pack-4567.pack"), "pack").unwrap();
    fs::write(git.join("refs/heads/main"), "next\n").unwrap();
    fs::write(git.join("refs/heads/topic"), "topic\n").unwrap();
    fs::write(git.join("refs/remotes/origin/main"), "next\n").unwrap();
    fs::create_dir(git.join("refs/remotes/upstream")).unwrap();
    let call = snapshot.settle().unwrap().unwrap();
    assert_eq!(
        kept(&journal, &call),
        [".git/refs/heads/main", ".git/refs/heads/topic"]
    );
    restore(&journal, &Selection::Call(call), Budget::default()).unwrap();
    assert_eq!(
        fs::read_to_string(git.join("refs/heads/main")).unwrap(),
        "main\n"
    );
    assert!(!git.join("refs/heads/topic").exists());
    assert!(git.join("objects/ff/00").exists());
}

#[test]
fn a_sealed_snapshot_keeps_a_nested_repository_whole() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    repository(&root.path().join("vendor/lib/.git"), 1);
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take_sealed(writer, Budget::default()).unwrap();
    assert!(snapshot.excluded.is_empty());
    assert!(snapshot
        .marks
        .contains_key(b"vendor/lib/.git/objects/a0".as_slice()));
}

#[test]
fn a_sealed_metadata_snapshot_of_a_shared_directory_fits_and_restores() {
    let home = tempfile::tempdir().unwrap();
    let common = tempfile::tempdir().unwrap();
    repository(common.path(), 50);
    fs::create_dir_all(common.path().join("worktrees/topic")).unwrap();
    fs::write(common.path().join("worktrees/topic/HEAD"), "head\n").unwrap();
    let scope: Vec<Vec<u8>> = ["objects", "refs", "logs", "worktrees/topic"]
        .iter()
        .map(|path| path.as_bytes().to_vec())
        .collect();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", common.path(), Origin::Run).unwrap();
    assert!(Snapshot::take_metadata(writer, scope.clone(), tight()).is_err());
    let writer = journal.begin("s", common.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take_metadata_sealed(writer, scope, tight()).unwrap();
    fs::remove_file(common.path().join("refs/heads/main")).unwrap();
    fs::write(common.path().join("worktrees/topic/HEAD"), "moved\n").unwrap();
    let call = snapshot.settle().unwrap().unwrap();
    assert_eq!(
        kept(&journal, &call),
        ["refs/heads/main", "worktrees/topic/HEAD"]
    );
    restore(&journal, &Selection::Call(call), Budget::default()).unwrap();
    assert_eq!(
        fs::read_to_string(common.path().join("refs/heads/main")).unwrap(),
        "main\n"
    );
}
