//! Sync tests for recovery after a partial sync, replaced paths and names
//! the host takes meanwhile.

use super::*;

#[test]
fn a_sync_that_installed_but_could_not_record_catches_up() {
    let l = layers("catch-up");
    write(&l.upper.join("notes.txt"), "one");
    let mut record = Record::new();
    sync_twice(&l, &mut record);
    let stale = record.clone();
    write(&l.upper.join("notes.txt"), "two");
    sync_twice(&l, &mut record);
    // The record write failed after the install: the workspace holds the
    // new bytes, the stored record the old ones.
    let mut record = stale;
    let synced = sync_twice(&l, &mut record);
    assert!(synced.conflicts.is_empty(), "{synced:?}");
    assert_eq!(
        fs::read_to_string(l.workspace.join("notes.txt")).unwrap(),
        "two"
    );
    assert_eq!(
        record.get(Path::new("notes.txt")),
        Some(&state(&l.workspace.join("notes.txt")).unwrap())
    );
    // A host edit to other bytes is still a conflict.
    write(&l.workspace.join("notes.txt"), "host");
    write(&l.upper.join("notes.txt"), "three");
    let synced = sync_twice(&l, &mut record);
    assert_eq!(synced.conflicts, vec![PathBuf::from("notes.txt")]);
}

#[test]
fn a_file_the_envelope_replaces_with_a_directory_is_planned_and_applied() {
    let l = layers("file-to-dir");
    write(&l.workspace.join("d"), "a file");
    write(&l.upper.join("d/a.txt"), "one");
    let mut record = Record::new();
    let checked = sync(&l.upper, &l.workspace, &[], &mut record, None, None).unwrap();
    assert!(checked.applied.contains(&PathBuf::from("d")));
    assert!(checked.applied.contains(&PathBuf::from("d/a.txt")));
    let allowed: BTreeSet<PathBuf> = checked.applied.iter().cloned().collect();
    let synced = sync(
        &l.upper,
        &l.workspace,
        &[],
        &mut record,
        Some(&allowed),
        None,
    )
    .unwrap();
    assert!(synced.pending.is_empty(), "{synced:?}");
    assert_eq!(
        fs::read_to_string(l.workspace.join("d/a.txt")).unwrap(),
        "one"
    );
}

#[test]
fn an_exclusive_install_never_replaces_an_entry_the_host_made() {
    let l = layers("exclusive");
    write(&l.upper.join("notes.txt"), "envelope");
    write(&l.workspace.join("notes.txt"), "host");
    let change = Change {
        relative: PathBuf::from("notes.txt"),
        kind: Kind::File,
    };
    assert!(apply_change_to(&change, &l.upper, &l.workspace, true).is_err());
    assert_eq!(
        fs::read_to_string(l.workspace.join("notes.txt")).unwrap(),
        "host"
    );
    let names: Vec<_> = fs::read_dir(&l.workspace).unwrap().collect();
    assert_eq!(names.len(), 1, "no staging copy is left behind");
    // A removal the host's entry would take is never made either.
    let gone = Change {
        relative: PathBuf::from("notes.txt"),
        kind: Kind::Whiteout,
    };
    assert!(apply_change_to(&gone, &l.upper, &l.workspace, true).is_ok());
    assert!(l.workspace.join("notes.txt").is_file());
}

#[test]
fn a_new_directory_left_writable_by_a_stopped_sync_gets_its_mode() {
    let l = layers("mode");
    write(&l.upper.join("d/a.txt"), "one");
    fs::set_permissions(l.upper.join("d"), fs::Permissions::from_mode(0o555)).unwrap();
    let mut record = Record::new();
    sync_twice(&l, &mut record);
    let mode = |path: &Path| fs::metadata(path).unwrap().mode() & 0o777;
    assert_eq!(mode(&l.workspace.join("d")), 0o555);
    // A sync stopped before setting the mode left the owner's write on.
    fs::set_permissions(l.workspace.join("d"), fs::Permissions::from_mode(0o755)).unwrap();
    sync_twice(&l, &mut record);
    assert_eq!(mode(&l.workspace.join("d")), 0o555);
    // A mode the host chose stays.
    fs::set_permissions(l.workspace.join("d"), fs::Permissions::from_mode(0o750)).unwrap();
    sync_twice(&l, &mut record);
    assert_eq!(mode(&l.workspace.join("d")), 0o750);
    fs::set_permissions(l.upper.join("d"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(l.workspace.join("d"), fs::Permissions::from_mode(0o755)).unwrap();
}
