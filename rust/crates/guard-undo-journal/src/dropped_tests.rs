use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::*;
use crate::record::{Origin, Prior};
use crate::restore::{restore, Selection};
use crate::retention::{expire_at, Retention};
use crate::snapshot::Snapshot;
use crate::Budget;

const FILES: usize = REMOVED_AT_ONCE + 40;

/// A project whose root holds a cache, so its own files are kept one by one,
/// and more of them than a run removes itself.
fn project() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("node_modules/dep")).unwrap();
    fs::write(root.path().join("node_modules/dep/index.js"), "x").unwrap();
    for file in 0..FILES {
        fs::write(
            root.path().join(format!("f{file}.txt")),
            format!("{file}\n"),
        )
        .unwrap();
    }
    root
}

fn snapshot(journal: &Journal, root: &Path) -> Snapshot {
    let writer = journal.begin("s", root, Origin::Run).unwrap();
    Snapshot::take(writer, Budget::default()).unwrap()
}

fn files_under(directory: &Path) -> usize {
    let Ok(entries) = fs::read_dir(directory) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| match entry.file_type() {
            Ok(kind) if kind.is_dir() => files_under(&entry.path()),
            _ => 1,
        })
        .sum()
}

fn wait_until(mut done: impl FnMut() -> bool) -> bool {
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(30) {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    done()
}

/// A folder set aside as a run that has ended would leave it.
fn left_aside(journal: &Journal, id: &str) -> PathBuf {
    let folder = journal.dropped_dir().join(id);
    owner_only_dir(&journal.dropped_dir()).unwrap();
    fs::create_dir_all(folder.join("t0")).unwrap();
    fs::write(folder.join("t0/old"), "old").unwrap();
    folder
}

#[test]
fn a_settled_run_keeps_only_what_changed_and_can_restore_it() {
    let home = tempfile::tempdir().unwrap();
    let root = project();
    let journal = Journal::open(home.path()).unwrap();
    let taken = snapshot(&journal, root.path());
    fs::write(root.path().join("f7.txt"), "changed\n").unwrap();
    fs::remove_file(root.path().join("f9.txt")).unwrap();
    let call = taken.settle().unwrap().unwrap();
    let (digest, _) = journal.find_call(&call).unwrap().unwrap();
    let blobs = journal
        .sessions_dir()
        .join(digest)
        .join(&call)
        .join("blobs");
    assert_eq!(files_under(&blobs), 2);
    // The copies were made together, whether or not files can be cloned here.
    let mut kept = fs::read_dir(&blobs).unwrap().flatten();
    assert!(kept.all(|entry| entry.file_type().unwrap().is_dir()));
    restore(&journal, &Selection::Call(call), Budget::default()).unwrap();
    for (name, text) in [("f7.txt", "7\n"), ("f9.txt", "9\n"), ("f8.txt", "8\n")] {
        assert_eq!(fs::read_to_string(root.path().join(name)).unwrap(), text);
    }
}

#[test]
fn a_large_run_that_changed_nothing_leaves_no_record_and_no_copies() {
    let home = tempfile::tempdir().unwrap();
    let root = project();
    let journal = Journal::open(home.path()).unwrap();
    assert_eq!(snapshot(&journal, root.path()).settle().unwrap(), None);
    assert!(journal.sessions().unwrap().is_empty());
    let session = journal.sessions_dir().join(Journal::session_digest("s"));
    assert!(!session.exists());
    assert!(wait_until(|| files_under(&journal.dropped_dir()) == 0));
}

#[test]
fn a_large_snapshot_of_a_run_that_never_started_is_discarded() {
    let home = tempfile::tempdir().unwrap();
    let root = project();
    let journal = Journal::open(home.path()).unwrap();
    let taken = snapshot(&journal, root.path());
    let call = taken.call().to_owned();
    taken.discard().unwrap();
    assert!(journal.find_call_for_restore(&call).unwrap().is_none());
    assert!(wait_until(|| files_under(home.path()) <= 3));
}

#[test]
fn a_cleanup_removes_every_folder_set_aside_and_nothing_else() {
    let home = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("mine.txt"), "mine").unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal.begin("s", home.path(), Origin::Run).unwrap();
    writer.keep(b"notes.txt", Prior::Absent);
    let call = writer.commit().unwrap().unwrap();
    let folders = [
        left_aside(&journal, &new_call_id().unwrap()),
        left_aside(&journal, &new_call_id().unwrap()),
    ];
    symlink(outside.path(), folders[0].join("link")).unwrap();
    let unknown = journal.dropped_dir().join("not-one-of-ours");
    fs::create_dir(&unknown).unwrap();
    journal.remove_dropped().unwrap();
    assert!(folders.iter().all(|folder| !folder.exists()));
    assert!(unknown.exists());
    assert!(outside.path().join("mine.txt").exists());
    assert!(journal.find_call(&call).unwrap().is_some());
}

#[test]
fn a_linked_cleanup_folder_is_never_entered() {
    let home = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let kept = outside.path().join(new_call_id().unwrap());
    fs::create_dir(&kept).unwrap();
    let journal = Journal::open(home.path()).unwrap();
    symlink(outside.path(), journal.dropped_dir()).unwrap();
    journal.remove_dropped().unwrap();
    journal.remove_dropped_now();
    assert!(journal.dropped().is_empty());
    assert!(kept.exists());
}

#[test]
fn a_second_cleanup_leaves_the_folders_to_the_first() {
    let home = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let folder = left_aside(&journal, &new_call_id().unwrap());
    let first = try_exclusive(&journal.dropped_dir().with_file_name(LOCK)).unwrap();
    assert!(first.is_some());
    journal.remove_dropped().unwrap();
    assert!(folder.exists());
    drop(first);
    journal.remove_dropped().unwrap();
    assert!(!folder.exists());
}

#[test]
fn expiry_removes_only_a_folder_whose_remover_is_gone() {
    let home = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let fresh = left_aside(&journal, &new_call_id().unwrap());
    let old = left_aside(&journal, "00000000000000000001-0a0b0c0d");
    expire_at(&journal, Retention::default(), crate::store::now_secs()).unwrap();
    assert!(wait_until(|| !old.exists()));
    assert!(fresh.exists());
}

#[test]
fn a_full_disk_removes_every_folder_set_aside() {
    let home = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let fresh = left_aside(&journal, &new_call_id().unwrap());
    // Another run is going on, so nothing expires.
    let _pin = journal.pin().unwrap();
    let retention = Retention {
        min_free: u64::MAX,
        ..Retention::default()
    };
    assert!(crate::retention::prepare(&journal, retention).is_err());
    assert!(!fresh.exists());
}

#[test]
fn directories_and_links_of_a_tree_count_towards_what_it_holds() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let (tree, _) = writer.new_tree();
    let mut unchanged = std::collections::HashSet::new();
    for number in 0..FILES {
        let path = format!("src/d{number}").into_bytes();
        writer.keep(&path, Prior::Dir { mode: 0o755 });
        unchanged.insert(path);
    }
    let file = b"src/only.txt".to_vec();
    let blob = crate::trees::file_in_tree(&tree, b"only.txt");
    writer.keep(
        &file,
        Prior::File {
            mode: 0o644,
            len: 1,
            blob,
        },
    );
    unchanged.insert(file);
    let dropped = crate::settle_trees::trim(&mut writer, &unchanged);
    assert_eq!(dropped.trees.len(), 1);
    assert_eq!(dropped.tree_entries, FILES + 1);
}
