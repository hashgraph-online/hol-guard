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
    assert!(!record[Path::new("d")].contains(OPEN));
    // A sync stopped before setting the mode left the owner's write on, and
    // its record still marks the directory it installed open. A check names
    // it, so the launcher runs the apply that finishes it.
    let settled = record[Path::new("d")].clone();
    let installed = identity(&l.workspace.join("d")).unwrap();
    let open = format!("{settled}{OPEN}={installed}");
    record.insert(PathBuf::from("d"), open.clone());
    fs::set_permissions(l.workspace.join("d"), fs::Permissions::from_mode(0o755)).unwrap();
    let checked = sync(&l.upper, &l.workspace, &[], &mut record, None, None).unwrap();
    assert_eq!(checked.applied, vec![PathBuf::from("d")]);
    // An apply that did not select it leaves it unfinished.
    let none = BTreeSet::new();
    let skipped = sync(&l.upper, &l.workspace, &[], &mut record, Some(&none), None).unwrap();
    assert_eq!(skipped.pending, vec![PathBuf::from("d")]);
    assert_eq!(mode(&l.workspace.join("d")), 0o755);
    assert_eq!(record[Path::new("d")], open);
    // The apply that selects it reports it applied once its mode is set.
    let finished = sync_twice(&l, &mut record);
    assert_eq!(finished.applied, vec![PathBuf::from("d")]);
    assert_eq!(mode(&l.workspace.join("d")), 0o555);
    assert_eq!(record[Path::new("d")], settled);
    // The same mode chosen by the host stays: nothing marks it unfinished.
    fs::set_permissions(l.workspace.join("d"), fs::Permissions::from_mode(0o755)).unwrap();
    write(&l.upper.join("other.txt"), "two");
    sync_twice(&l, &mut record);
    assert_eq!(mode(&l.workspace.join("d")), 0o755);
    // A directory the host put at the name before the mode was set is the
    // host's: its mode stays and the name reads as a conflict.
    record.insert(PathBuf::from("d"), open);
    fs::rename(l.workspace.join("d"), l.workspace.join("old-d")).unwrap();
    fs::create_dir(l.workspace.join("d")).unwrap();
    fs::set_permissions(l.workspace.join("d"), fs::Permissions::from_mode(0o755)).unwrap();
    // The host's directory holds the bytes the record has; the envelope's
    // newer bytes below it wait rather than land in the host's directory.
    write(&l.workspace.join("d/a.txt"), "one");
    fs::set_permissions(l.upper.join("d"), fs::Permissions::from_mode(0o755)).unwrap();
    write(&l.upper.join("d/a.txt"), "two");
    fs::set_permissions(l.upper.join("d"), fs::Permissions::from_mode(0o555)).unwrap();
    let checked = sync(&l.upper, &l.workspace, &[], &mut record, None, None).unwrap();
    assert_eq!(checked.conflicts, vec![PathBuf::from("d")]);
    assert!(
        !checked.applied.contains(&PathBuf::from("d/a.txt")),
        "{checked:?}"
    );
    assert!(
        checked.pending.contains(&PathBuf::from("d/a.txt")),
        "{checked:?}"
    );
    sync(
        &l.upper,
        &l.workspace,
        &[],
        &mut record,
        Some(&BTreeSet::new()),
        None,
    )
    .unwrap();
    assert_eq!(mode(&l.workspace.join("d")), 0o755);
    fs::set_permissions(l.upper.join("d"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(l.workspace.join("old-d"), fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn a_host_removal_at_the_root_after_a_sync_wrote_there_is_a_conflict() {
    let l = layers("root-listing");
    write(&l.workspace.join("notes.txt"), "launch");
    let started = now_ns();
    std::thread::sleep(std::time::Duration::from_millis(20));
    write(&l.upper.join("draft.txt"), "envelope");
    let mut record = Record::new();
    let checked = sync(
        &l.upper,
        &l.workspace,
        &[],
        &mut record,
        None,
        Some(started),
    )
    .unwrap();
    let allowed: BTreeSet<PathBuf> = checked.applied.iter().cloned().collect();
    sync(
        &l.upper,
        &l.workspace,
        &[],
        &mut record,
        Some(&allowed),
        Some(started),
    )
    .unwrap();
    assert!(l.workspace.join("draft.txt").is_file());
    std::thread::sleep(std::time::Duration::from_millis(20));
    // The host removes a launch-time file no sync recorded; the envelope
    // then makes that name again.
    fs::remove_file(l.workspace.join("notes.txt")).unwrap();
    write(&l.upper.join("notes.txt"), "envelope");
    let checked = sync(
        &l.upper,
        &l.workspace,
        &[],
        &mut record,
        None,
        Some(started),
    )
    .unwrap();
    assert_eq!(checked.conflicts, vec![PathBuf::from("notes.txt")]);
}

#[cfg(target_os = "linux")]
#[test]
fn a_new_directory_a_sync_could_not_record_is_a_conflict() {
    let l = layers("dir-catch-up");
    opaque(&l.upper.join("d"));
    let started = now_ns();
    std::thread::sleep(std::time::Duration::from_millis(20));
    // A sync made the empty directory, then could not write its record. The
    // next check cannot tell that directory from one the host made, so it
    // holds the change rather than writing into it.
    let mut record = Record::new();
    sync_twice(&l, &mut record);
    assert!(l.workspace.join("d").is_dir());
    let mut record = Record::new();
    write(&l.upper.join("d/a.txt"), "one");
    let checked = sync(
        &l.upper,
        &l.workspace,
        &[],
        &mut record,
        None,
        Some(started),
    )
    .unwrap();
    assert!(!checked.conflicts.is_empty());
    assert!(!l.workspace.join("d/a.txt").exists());

    // A directory the host filled is still a conflict.
    let l = layers("dir-host-filled");
    opaque(&l.upper.join("d"));
    let started = now_ns();
    std::thread::sleep(std::time::Duration::from_millis(20));
    write(&l.workspace.join("d/host.txt"), "host");
    let mut record = Record::new();
    let checked = sync(
        &l.upper,
        &l.workspace,
        &[],
        &mut record,
        None,
        Some(started),
    )
    .unwrap();
    assert_eq!(checked.conflicts, vec![PathBuf::from("d")]);
    assert!(l.workspace.join("d/host.txt").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn a_host_removal_below_a_directory_the_envelope_replaces_is_a_conflict() {
    let l = layers("removed-below");
    write(&l.workspace.join("d/a.txt"), "launch");
    write(&l.workspace.join("d/b.txt"), "launch");
    write(&l.upper.join("d/b.txt"), "envelope");
    let started = now_ns();
    std::thread::sleep(std::time::Duration::from_millis(20));
    let mut record = Record::new();
    let checked = sync(
        &l.upper,
        &l.workspace,
        &[],
        &mut record,
        None,
        Some(started),
    )
    .unwrap();
    let allowed: BTreeSet<PathBuf> = checked.applied.iter().cloned().collect();
    sync(
        &l.upper,
        &l.workspace,
        &[],
        &mut record,
        Some(&allowed),
        Some(started),
    )
    .unwrap();
    assert!(!record.contains_key(Path::new("d/a.txt")));
    // The host removes a file no sync recorded; the envelope then replaces
    // the directory with one that makes that name again.
    //
    // The file system's clock moves in steps of a few milliseconds. A removal
    // in the same step as the sync's own write leaves the listing time as it
    // was, so the removal waits for the next one.
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::remove_file(l.workspace.join("d/a.txt")).unwrap();
    fs::rename(l.upper.join("d"), l.upper.with_file_name("old-d")).unwrap();
    opaque(&l.upper.join("d"));
    write(&l.upper.join("d/a.txt"), "envelope");
    let checked = sync(
        &l.upper,
        &l.workspace,
        &[],
        &mut record,
        None,
        Some(started),
    )
    .unwrap();
    assert_eq!(checked.conflicts, vec![PathBuf::from("d")]);
    assert!(!l.workspace.join("d/a.txt").exists());
    // A recorded path the host removed is a conflict too.
    let mut lost = record.clone();
    lost.insert(PathBuf::from("d/gone.txt"), "file:644:00".to_owned());
    let live = state(&l.workspace.join("d")).unwrap();
    let change = Change {
        relative: PathBuf::from("d"),
        kind: Kind::NewDirectory,
    };
    let applied = apply_guarded(
        &change,
        &l.upper,
        &l.workspace,
        &live,
        &lost,
        None,
        &mut Vec::new(),
    );
    assert!(applied.unwrap().is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn a_removal_applies_and_leaves_nothing_aside() {
    let l = layers("whiteout-taken");
    write(&l.workspace.join("notes.txt"), "one");
    let live = state(&l.workspace.join("notes.txt")).unwrap();
    // An exclusive whiteout is installed without reading the upper entry, so
    // no device node is needed where the platform refuses one.
    let change = Change {
        relative: PathBuf::from("notes.txt"),
        kind: Kind::Whiteout,
    };
    let mut leftover = Vec::new();
    let applied = apply_guarded(
        &change,
        &l.upper,
        &l.workspace,
        &live,
        &Record::new(),
        None,
        &mut leftover,
    );
    assert_eq!(applied.unwrap(), Some(None));
    assert!(!l.workspace.join("notes.txt").exists());
    assert!(leftover.is_empty());
}

#[test]
fn a_host_removal_before_the_first_sync_is_a_conflict() {
    let l = layers("removal");
    write(&l.workspace.join("notes.txt"), "before");
    let started = now_ns();
    std::thread::sleep(std::time::Duration::from_millis(20));
    // The envelope edits a file that existed at launch; the host removes it.
    write(&l.upper.join("notes.txt"), "envelope");
    fs::remove_file(l.workspace.join("notes.txt")).unwrap();
    let mut record = Record::new();
    let checked = sync(
        &l.upper,
        &l.workspace,
        &[],
        &mut record,
        None,
        Some(started),
    )
    .unwrap();
    assert_eq!(checked.conflicts, vec![PathBuf::from("notes.txt")]);
    assert!(checked.applied.is_empty());
    assert!(!l.workspace.join("notes.txt").exists());
}

#[test]
fn a_new_file_in_a_folder_the_host_left_alone_still_applies() {
    let l = layers("new-file");
    write(&l.workspace.join("src/lib.txt"), "before");
    let started = now_ns();
    std::thread::sleep(std::time::Duration::from_millis(20));
    write(&l.upper.join("src/new.txt"), "envelope");
    let mut record = Record::new();
    let checked = sync(
        &l.upper,
        &l.workspace,
        &[],
        &mut record,
        None,
        Some(started),
    )
    .unwrap();
    assert!(checked.conflicts.is_empty());
    assert!(checked.applied.contains(&PathBuf::from("src/new.txt")));
}

#[cfg(target_os = "linux")]
#[test]
fn a_host_edit_below_a_directory_after_the_check_is_never_removed() {
    let l = layers("guarded-dir");
    write(&l.workspace.join("d/a.txt"), "old");
    let mut record = Record::new();
    record.insert(PathBuf::from("d"), DIRECTORY.to_owned());
    record.insert(
        PathBuf::from("d/a.txt"),
        state(&l.workspace.join("d/a.txt")).unwrap(),
    );
    opaque(&l.upper.join("d"));
    let live = state(&l.workspace.join("d")).unwrap();
    // The host writes below the directory after the sync compared it.
    write(&l.workspace.join("d/a.txt"), "new");
    let change = Change {
        relative: PathBuf::from("d"),
        kind: Kind::NewDirectory,
    };
    assert!(apply_guarded(
        &change,
        &l.upper,
        &l.workspace,
        &live,
        &record,
        None,
        &mut Vec::new()
    )
    .unwrap()
    .is_none());
    assert_eq!(
        fs::read_to_string(l.workspace.join("d/a.txt")).unwrap(),
        "new"
    );
}
