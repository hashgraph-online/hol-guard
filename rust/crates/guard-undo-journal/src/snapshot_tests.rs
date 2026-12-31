use std::fs;
use std::io::Write;

use super::Snapshot;
use crate::record::{decode, Origin, Prior};
use crate::store::Journal;
use crate::Budget;

fn kept_paths(journal: &Journal, call: &str) -> Vec<(String, Prior)> {
    let (_, record) = journal.find_call(call).unwrap().unwrap();
    let mut kept: Vec<(String, Prior)> = record
        .entries
        .into_iter()
        .map(|kept| {
            (
                String::from_utf8(decode(&kept.path).unwrap()).unwrap(),
                kept.prior,
            )
        })
        .collect();
    kept.sort_by(|a, b| a.0.cmp(&b.0));
    kept
}

fn workspace() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(root.path().join("src/lib.rs"), "fn a() {}\n").unwrap();
    fs::write(root.path().join("src/main.rs"), "fn main() {}\n").unwrap();
    fs::write(root.path().join("README.md"), "readme\n").unwrap();
    fs::write(root.path().join(".env"), "EXAMPLE_SETTING=1\n").unwrap();
    root
}

#[test]
fn a_run_that_changes_nothing_leaves_no_record() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    let _ = fs::read(root.path().join("README.md")).unwrap();
    assert_eq!(snapshot.settle().unwrap(), None);
    assert!(journal.sessions().unwrap().is_empty());
}

#[test]
fn a_run_keeps_only_what_it_changed_deleted_or_created() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(root.path().join("src/lib.rs"))
        .unwrap()
        .write_all(b"// edit\n")
        .unwrap();
    fs::remove_file(root.path().join(".env")).unwrap();
    fs::create_dir(root.path().join("out")).unwrap();
    fs::write(root.path().join("out/report.txt"), "new").unwrap();
    let call = snapshot.settle().unwrap().unwrap();
    let kept = kept_paths(&journal, &call);
    let paths: Vec<&str> = kept.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(paths, [".env", "out", "src/lib.rs"]);
    assert!(matches!(kept[0].1, Prior::File { len: 18, .. }));
    assert_eq!(kept[1].1, Prior::Absent);
}

#[test]
fn a_recursive_delete_keeps_every_entry_it_removed() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    fs::remove_dir_all(root.path().join("src")).unwrap();
    let call = snapshot.settle().unwrap().unwrap();
    let paths: Vec<String> = kept_paths(&journal, &call)
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    assert_eq!(paths, ["src", "src/lib.rs", "src/main.rs"]);
}

#[test]
fn rebuildable_output_is_not_kept() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    fs::create_dir_all(root.path().join("node_modules/left-pad")).unwrap();
    fs::write(root.path().join("node_modules/left-pad/index.js"), "x").unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    fs::remove_dir_all(root.path().join("node_modules")).unwrap();
    assert_eq!(snapshot.settle().unwrap(), None);
}

#[test]
fn a_snapshot_over_the_entry_budget_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let budget = Budget {
        entries: 2,
        ..Budget::default()
    };
    assert!(Snapshot::take(writer, budget).is_err());
    assert!(journal.sessions().unwrap().is_empty());
}

#[test]
fn an_untouched_socket_is_not_taken_for_new() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let _listener = std::os::unix::net::UnixListener::bind(root.path().join("agent.sock")).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    fs::write(root.path().join("README.md"), "changed\n").unwrap();
    let call = snapshot.settle().unwrap().unwrap();
    let kept: Vec<String> = kept_paths(&journal, &call)
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    assert_eq!(kept, ["README.md"]);
    crate::restore::restore(
        &journal,
        &crate::restore::Selection::Call(call),
        Budget::default(),
    )
    .unwrap();
    assert!(root.path().join("agent.sock").exists());
}

#[test]
fn the_snapshot_is_restorable_before_it_settles() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    let call = snapshot.call().to_owned();
    fs::write(root.path().join("README.md"), "changed\n").unwrap();
    // The run's process dies: the snapshot never settles.
    drop(snapshot);
    crate::restore::restore(
        &journal,
        &crate::restore::Selection::Call(call),
        Budget::default(),
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(root.path().join("README.md")).unwrap(),
        "readme\n"
    );
}

#[test]
fn a_build_directory_whose_marker_the_run_removed_is_not_taken_for_new() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    fs::write(root.path().join("Cargo.toml"), "[package]\n").unwrap();
    fs::create_dir_all(root.path().join("target/cache")).unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    fs::remove_file(root.path().join("Cargo.toml")).unwrap();
    let call = snapshot.settle().unwrap().unwrap();
    let kept = kept_paths(&journal, &call);
    assert!(kept.iter().all(|(path, _)| path != "target"), "{kept:?}");
    assert!(kept.iter().any(|(path, _)| path == "Cargo.toml"));
}

#[test]
fn a_directory_a_new_marker_makes_rebuildable_is_still_judged() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    fs::create_dir_all(root.path().join("target/a")).unwrap();
    fs::write(root.path().join("target/a/kept.txt"), "kept\n").unwrap();
    fs::write(root.path().join("target/a/edited.txt"), "before\n").unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    fs::write(root.path().join("Cargo.toml"), "[package]\n").unwrap();
    fs::write(root.path().join("target/a/edited.txt"), "after\n").unwrap();
    let call = snapshot.settle().unwrap().unwrap();
    let kept: Vec<String> = kept_paths(&journal, &call)
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    assert!(kept.contains(&"Cargo.toml".to_owned()), "{kept:?}");
    assert!(kept.contains(&"target/a/edited.txt".to_owned()), "{kept:?}");
    assert!(!kept.contains(&"target/a/kept.txt".to_owned()), "{kept:?}");
}

#[test]
fn a_scoped_snapshot_keeps_only_the_named_paths_and_their_parents() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("refs/heads")).unwrap();
    fs::write(root.path().join("refs/heads/main"), "aaaa\n").unwrap();
    fs::create_dir_all(root.path().join("worktrees/feature")).unwrap();
    fs::write(root.path().join("worktrees/feature/HEAD"), "ref\n").unwrap();
    fs::write(root.path().join("config"), "[core]\n").unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let scope = vec![
        b"refs".to_vec(),
        b"packed-refs".to_vec(),
        b"worktrees/feature/HEAD".to_vec(),
    ];
    let snapshot = Snapshot::take_scoped(writer, scope, Budget::default()).unwrap();
    fs::write(root.path().join("refs/heads/main"), "bbbb\n").unwrap();
    fs::write(root.path().join("worktrees/feature/HEAD"), "other\n").unwrap();
    fs::write(root.path().join("packed-refs"), "# pack\n").unwrap();
    fs::write(root.path().join("config"), "[core]\nx = 1\n").unwrap();
    fs::write(root.path().join("FETCH_HEAD"), "x\n").unwrap();
    let call = snapshot.settle().unwrap().unwrap();
    let paths: Vec<String> = kept_paths(&journal, &call)
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    assert_eq!(
        paths,
        ["packed-refs", "refs/heads/main", "worktrees/feature/HEAD"]
    );
}

#[test]
fn settling_waits_for_a_restore_that_may_have_planned_from_the_full_snapshot() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    fs::write(root.path().join("README.md"), "changed\n").unwrap();
    let gate = journal.restore_gate().unwrap();
    std::thread::scope(|scope| {
        let settling = scope.spawn(move || snapshot.settle().unwrap());
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(!settling.is_finished());
        drop(gate);
        let call = settling.join().unwrap().unwrap();
        let kept: Vec<String> = kept_paths(&journal, &call)
            .into_iter()
            .map(|(path, _)| path)
            .collect();
        assert_eq!(kept, ["README.md"]);
    });
}

#[test]
fn a_metadata_snapshot_keeps_the_admin_entry_of_a_worktree_named_like_a_cache() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("worktrees/node_modules")).unwrap();
    fs::write(root.path().join("worktrees/node_modules/index"), "before\n").unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let scope = vec![b"worktrees/node_modules".to_vec()];
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take_metadata(writer, scope.clone(), Budget::default()).unwrap();
    fs::write(root.path().join("worktrees/node_modules/index"), "after\n").unwrap();
    let call = snapshot.settle().unwrap().unwrap();
    let paths: Vec<String> = kept_paths(&journal, &call)
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    assert!(paths.contains(&"worktrees/node_modules/index".to_owned()));
    // An ordinary scoped snapshot still skips the cache-named directory.
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take_scoped(writer, scope, Budget::default()).unwrap();
    fs::write(root.path().join("worktrees/node_modules/index"), "again\n").unwrap();
    assert_eq!(snapshot.settle().unwrap(), None);
}

#[test]
fn a_discarded_snapshot_leaves_no_record() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    let call = snapshot.call().to_owned();
    assert!(journal.find_call(&call).unwrap().is_some());
    snapshot.discard().unwrap();
    assert!(journal.find_call(&call).unwrap().is_none());
    assert!(journal.sessions().unwrap().is_empty());
}

#[test]
fn a_settling_walk_that_cannot_read_a_directory_leaves_the_record_unsettled() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    fs::write(root.path().join("README.md"), "changed\n").unwrap();
    let src = root.path().join("src");
    fs::set_permissions(&src, fs::Permissions::from_mode(0o000)).unwrap();
    let call = snapshot.settle();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
    let call = call.unwrap().unwrap();
    let (_, record) = journal.find_call(&call).unwrap().unwrap();
    assert!(record.provisional);
    // Unchanged files below the unread directory are still kept.
    let kept = kept_paths(&journal, &call);
    assert!(kept.iter().any(|(path, _)| path == "src/lib.rs"));
}

#[test]
fn a_settling_walk_that_reads_the_whole_root_settles_the_record() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    fs::write(root.path().join("README.md"), "changed\n").unwrap();
    let call = snapshot.settle().unwrap().unwrap();
    let (_, record) = journal.find_call(&call).unwrap().unwrap();
    assert!(!record.provisional);
}

#[test]
fn an_incomplete_empty_settle_keeps_only_provisional_status_without_later_edit_reversion() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("session", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    let call = snapshot.call().to_owned();
    let (digest, full) = journal.find_call(&call).unwrap().unwrap();
    let blobs: Vec<_> = full
        .entries
        .iter()
        .filter_map(|entry| match &entry.prior {
            Prior::File { blob, .. } => journal.blob(&digest, &call, blob),
            _ => None,
        })
        .collect();
    assert!(!blobs.is_empty());
    assert!(blobs.iter().all(|blob| blob.open().is_some()));
    let (now, complete) = snapshot.current();
    assert!(complete);
    // Every captured entry was observed unchanged, but a traversal could not
    // prove the absence of new paths in a region it did not completely read.
    fs::write(root.path().join("unknown-new-file"), "unknown").unwrap();
    assert_eq!(
        snapshot.settle_against(now, false).unwrap(),
        Some(call.clone())
    );
    let (_, record) = journal.find_call(&call).unwrap().unwrap();
    assert!(record.provisional);
    assert!(record.entries.is_empty());
    assert!(blobs.iter().all(|blob| blob.open().is_none()));
    fs::write(root.path().join("README.md"), "later edit").unwrap();
    let restored = crate::restore::restore(
        &journal,
        &crate::restore::Selection::Call(call),
        Budget::default(),
    )
    .unwrap();
    assert_eq!(restored.paths, 0);
    assert_eq!(restored.skipped, 0);
    assert!(restored.undo.is_none());
    assert_eq!(
        fs::read_to_string(root.path().join("README.md")).unwrap(),
        "later edit"
    );
    assert_eq!(
        fs::read_to_string(root.path().join("unknown-new-file")).unwrap(),
        "unknown"
    );
}

#[test]
fn trimmed_blobs_survive_record_directory_sync_failure() {
    let home = tempfile::tempdir().unwrap();
    let call = home.path().join("call");
    let blobs = call.join("blobs");
    let blob = blobs.join("0");
    fs::create_dir_all(&blobs).unwrap();
    fs::write(&blob, "old bytes").unwrap();
    let names = vec!["0".to_owned()];
    assert!(!super::remove_trimmed_blobs(&blobs, &names, |dir| {
        assert_eq!(dir, call);
        Err(std::io::Error::other("injected directory sync failure"))
    }));
    assert_eq!(fs::read_to_string(&blob).unwrap(), "old bytes");
    assert!(super::remove_trimmed_blobs(&blobs, &names, |dir| {
        assert_eq!(dir, call);
        fs::File::open(dir)?.sync_all()
    }));
    assert!(!blob.exists());
}

/// Changes that leave a file's name, size or both as they were are still
/// found, whichever way the folder was listed when the copy was made.
#[test]
fn a_change_in_place_is_kept_whatever_it_leaves_alone() {
    use std::os::unix::fs::{FileExt, PermissionsExt};
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let root = root.path();
    fs::create_dir(root.join("many")).unwrap();
    for number in 0..300 {
        fs::write(root.join(format!("many/{number:03}")), "before\n").unwrap();
    }
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root, Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    let open = |name: &str| {
        fs::OpenOptions::new()
            .write(true)
            .open(root.join(name))
            .unwrap()
    };
    open("many/007").write_all_at(b"B", 0).unwrap();
    open("many/150").set_len(0).unwrap();
    fs::set_permissions(root.join("many/299"), fs::Permissions::from_mode(0o600)).unwrap();
    let call = snapshot.settle().unwrap().expect("three files changed");
    let kept: Vec<_> = kept_paths(&journal, &call)
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    assert_eq!(kept, ["many/007", "many/150", "many/299"]);
}
