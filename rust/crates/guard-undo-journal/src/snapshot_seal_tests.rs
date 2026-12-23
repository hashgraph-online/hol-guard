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
    assert!(snapshot.marks.contains_key(b".git/objects/a0".as_slice()));
    for left_out in [
        ".git/objects/a0/00000000000000000000000000000000000000",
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
fn a_sealed_run_that_changes_what_the_seal_does_not_cover_is_undone() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let git = root.path().join(".git");
    repository(&git, 2);
    fs::write(git.join("objects/a0/notes.txt"), "notes\n").unwrap();
    fs::set_permissions(git.join("objects/a0"), fs::Permissions::from_mode(0o755)).unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take_sealed(writer, Budget::default()).unwrap();
    // The seal protects the object files, not the directory's mode or an
    // entry beside them, so the run can change both and a new object too.
    fs::write(git.join("objects/a0/notes.txt"), "changed\n").unwrap();
    fs::write(git.join("objects/a0/11"), "blob").unwrap();
    fs::set_permissions(git.join("objects/a0"), fs::Permissions::from_mode(0o705)).unwrap();
    let call = snapshot.settle().unwrap().unwrap();
    let paths = kept(&journal, &call);
    assert!(paths.contains(&".git/objects/a0".to_owned()), "{paths:?}");
    assert!(paths.contains(&".git/objects/a0/notes.txt".to_owned()));
    assert!(paths.iter().all(|path| !path.ends_with("/11")));
    restore(&journal, &Selection::Call(call), Budget::default()).unwrap();
    let mode = fs::metadata(git.join("objects/a0"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o755);
    assert_eq!(
        fs::read_to_string(git.join("objects/a0/notes.txt")).unwrap(),
        "notes\n"
    );
    assert!(git.join("objects/a0/11").exists());
}

#[test]
fn a_sealed_run_that_deletes_an_unsealed_entry_in_an_object_directory_gets_it_back() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let git = root.path().join(".git");
    repository(&git, 1);
    fs::write(git.join("objects/a0/notes.txt"), "notes\n").unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take_sealed(writer, Budget::default()).unwrap();
    fs::remove_file(git.join("objects/a0/notes.txt")).unwrap();
    let call = snapshot.settle().unwrap().unwrap();
    assert_eq!(kept(&journal, &call), [".git/objects/a0/notes.txt"]);
    restore(&journal, &Selection::Call(call), Budget::default()).unwrap();
    assert_eq!(
        fs::read_to_string(git.join("objects/a0/notes.txt")).unwrap(),
        "notes\n"
    );
}

/// A box can rewrite an object through a second name, which the seal's path
/// rules do not cover, so an object with one is kept and restored.
#[test]
fn a_sealed_run_that_rewrites_an_object_through_a_second_name_is_undone() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let git = root.path().join(".git");
    repository(&git, 2);
    let alias = root.path().join("alias.txt");
    let pack_alias = root.path().join("pack-alias.txt");
    fs::hard_link(git.join("objects/a0").join(format!("{:038x}", 1)), &alias).unwrap();
    fs::hard_link(git.join("objects/pack/pack-0123abcd.pack"), &pack_alias).unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take_sealed(writer, Budget::default()).unwrap();
    // Open in place, as a box writing through the alias would. The sealed
    // names stay as they were; only the shared contents change.
    fs::write(&alias, "forged").unwrap();
    fs::write(&pack_alias, "forged").unwrap();
    fs::write(git.join("objects/a0").join(format!("{:038x}", 9)), "new").unwrap();
    let call = snapshot.settle().unwrap().unwrap();
    let paths = kept(&journal, &call);
    let object = format!(".git/objects/a0/{:038x}", 1);
    assert!(paths.contains(&object), "{paths:?}");
    assert!(paths.contains(&".git/objects/pack/pack-0123abcd.pack".to_owned()));
    // An object the run added is still the run's own.
    assert!(paths
        .iter()
        .all(|path| !path.ends_with(&format!("{:038x}", 9))));
    restore(&journal, &Selection::Call(call), Budget::default()).unwrap();
    assert_eq!(fs::read_to_string(&alias).unwrap(), "blob");
    assert_eq!(fs::read_to_string(&pack_alias).unwrap(), "pack");
    assert!(git.join("objects/a0").join(format!("{:038x}", 9)).exists());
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
    assert!(snapshot.marks.contains_key(
        b"vendor/lib/.git/objects/a0/00000000000000000000000000000000000000".as_slice()
    ));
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
