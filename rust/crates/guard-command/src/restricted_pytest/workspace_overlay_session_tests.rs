use super::*;
use serde_json::json;

struct Layers {
    workspace: PathBuf,
    upper: PathBuf,
    record: PathBuf,
}

fn layers(name: &str) -> Layers {
    let root = std::env::temp_dir().join(format!("guard-envelope-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let workspace = root.join("ws");
    let upper = root.join("upper");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&upper).unwrap();
    let root = root.canonicalize().unwrap();
    Layers {
        workspace: root.join("ws"),
        upper: root.join("upper"),
        record: root.join("record.json"),
    }
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

/// Check, then apply what the check named, as the launcher does.
fn sync_twice(l: &Layers, record: &mut Record) -> Synced {
    let checked = sync(&l.upper, &l.workspace, &[], record, None, None).unwrap();
    let allowed: BTreeSet<PathBuf> = checked.applied.iter().cloned().collect();
    sync(&l.upper, &l.workspace, &[], record, Some(&allowed), None).unwrap()
}

#[test]
fn a_new_file_reaches_the_workspace_and_a_repeat_sync_changes_nothing() {
    let l = layers("new");
    write(&l.upper.join("src/lib.txt"), "one");
    let mut record = Record::new();
    let synced = sync_twice(&l, &mut record);
    assert_eq!(
        fs::read_to_string(l.workspace.join("src/lib.txt")).unwrap(),
        "one"
    );
    assert!(synced.applied.contains(&PathBuf::from("src/lib.txt")));
    let again = sync_twice(&l, &mut record);
    assert_eq!(again, Synced::default());
}

#[test]
fn a_later_envelope_write_reaches_the_workspace() {
    let l = layers("rewrite");
    write(&l.upper.join("notes.txt"), "one");
    let mut record = Record::new();
    sync_twice(&l, &mut record);
    write(&l.upper.join("notes.txt"), "two");
    let synced = sync_twice(&l, &mut record);
    assert_eq!(synced.applied, vec![PathBuf::from("notes.txt")]);
    assert_eq!(
        fs::read_to_string(l.workspace.join("notes.txt")).unwrap(),
        "two"
    );
}

#[test]
fn a_host_edit_since_the_last_sync_is_never_overwritten() {
    let l = layers("conflict");
    write(&l.upper.join("notes.txt"), "one");
    let mut record = Record::new();
    sync_twice(&l, &mut record);
    write(&l.workspace.join("notes.txt"), "host");
    write(&l.upper.join("notes.txt"), "envelope");
    let synced = sync_twice(&l, &mut record);
    assert_eq!(synced.conflicts, vec![PathBuf::from("notes.txt")]);
    assert_eq!(
        fs::read_to_string(l.workspace.join("notes.txt")).unwrap(),
        "host"
    );
}

#[test]
fn a_host_edit_the_envelope_did_not_touch_is_not_a_conflict() {
    let l = layers("host-only");
    write(&l.upper.join("notes.txt"), "one");
    let mut record = Record::new();
    sync_twice(&l, &mut record);
    write(&l.workspace.join("notes.txt"), "host");
    let synced = sync_twice(&l, &mut record);
    assert_eq!(synced, Synced::default());
    assert_eq!(
        fs::read_to_string(l.workspace.join("notes.txt")).unwrap(),
        "host"
    );
}

#[test]
fn a_protected_write_is_held_and_the_other_changes_still_apply() {
    let l = layers("held");
    write(&l.workspace.join(".git/HEAD"), "ref: refs/heads/main\n");
    fs::create_dir_all(l.workspace.join(".git/hooks")).unwrap();
    write(&l.upper.join(".git/hooks/pre-commit"), "x");
    write(&l.upper.join("nested/.vscode/tasks.json"), "x");
    write(&l.upper.join("ok.txt"), "x");
    let mut record = Record::new();
    let synced = sync_twice(&l, &mut record);
    assert!(synced
        .held
        .contains(&PathBuf::from(".git/hooks/pre-commit")));
    assert!(synced
        .held
        .iter()
        .any(|path| path.starts_with("nested/.vscode")));
    assert!(!l.workspace.join(".git/hooks/pre-commit").exists());
    assert!(!l.workspace.join("nested/.vscode/tasks.json").exists());
    assert!(l.workspace.join("ok.txt").exists());
}

#[test]
fn the_apply_takes_only_the_paths_the_check_named() {
    let l = layers("named");
    write(&l.upper.join("first.txt"), "x");
    let mut record = Record::new();
    let checked = sync(&l.upper, &l.workspace, &[], &mut record, None, None).unwrap();
    write(&l.upper.join("second.txt"), "x");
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
    assert_eq!(synced.applied, vec![PathBuf::from("first.txt")]);
    assert!(!l.workspace.join("second.txt").exists());
}

#[test]
fn the_operation_keeps_its_record_between_syncs() {
    let l = layers("operation");
    write(&l.upper.join("a.txt"), "one");
    let request = |apply: Option<Vec<&str>>| {
        let mut request = json!({
            "workspace": l.workspace,
            "upper": l.upper,
            "write_denials": [],
            "record": l.record,
        });
        if let Some(apply) = apply {
            request["apply"] = json!(apply);
        }
        evaluate("sync_session_overlay", &request).unwrap()
    };
    assert_eq!(request(None)["value"]["applied"], json!(["a.txt"]));
    assert_eq!(
        request(Some(vec!["a.txt"]))["value"]["applied"],
        json!(["a.txt"])
    );
    write(&l.workspace.join("a.txt"), "host");
    write(&l.upper.join("a.txt"), "two");
    assert_eq!(request(None)["value"]["conflicts"], json!(["a.txt"]));
}

#[test]
fn the_operation_refuses_a_record_inside_the_workspace_or_the_upper_layer() {
    let l = layers("apart");
    for record in [l.workspace.join("record.json"), l.upper.join("record.json")] {
        let reply = evaluate(
            "sync_session_overlay",
            &json!({
                "workspace": l.workspace,
                "upper": l.upper,
                "write_denials": [],
                "record": record,
            }),
        )
        .unwrap();
        assert!(reply.get("value").is_none(), "{reply}");
    }
}

#[cfg(target_os = "linux")]
fn opaque(path: &Path) {
    fs::create_dir_all(path).unwrap();
    rustix::fs::lsetxattr(
        path,
        "user.overlay.opaque",
        b"y",
        rustix::fs::XattrFlags::empty(),
    )
    .unwrap();
}

#[cfg(target_os = "linux")]
fn whiteout(path: &Path) {
    use nix::sys::stat::{mknod, Mode, SFlag};
    mknod(path, SFlag::S_IFCHR, Mode::from_bits_truncate(0o600), 0).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn a_directory_the_envelope_replaces_after_a_sync_replaces_the_live_one() {
    let l = layers("replace");
    write(&l.upper.join("d/a.txt"), "one");
    let mut record = Record::new();
    sync_twice(&l, &mut record);
    assert!(l.workspace.join("d/a.txt").exists());
    // The envelope removes `d` and makes a new one. The old copy is moved
    // aside rather than deleted so the new one cannot reuse its inode.
    fs::rename(l.upper.join("d"), l.upper.with_file_name("old-d")).unwrap();
    opaque(&l.upper.join("d"));
    write(&l.upper.join("d/b.txt"), "two");
    let synced = sync_twice(&l, &mut record);
    assert!(synced.applied.contains(&PathBuf::from("d")));
    assert!(!l.workspace.join("d/a.txt").exists());
    assert_eq!(
        fs::read_to_string(l.workspace.join("d/b.txt")).unwrap(),
        "two"
    );
    assert!(!record.contains_key(Path::new("d/a.txt")));
    assert_eq!(sync_twice(&l, &mut record), Synced::default());
}

#[cfg(target_os = "linux")]
#[test]
fn removing_a_directory_with_a_host_edit_below_it_is_a_conflict() {
    let l = layers("remove-edited");
    write(&l.workspace.join("d/a.txt"), "one");
    write(&l.upper.join("d/a.txt"), "two");
    let mut record = Record::new();
    sync_twice(&l, &mut record);
    write(&l.workspace.join("d/a.txt"), "host");
    fs::remove_dir_all(l.upper.join("d")).unwrap();
    whiteout(&l.upper.join("d"));
    let synced = sync_twice(&l, &mut record);
    assert_eq!(synced.conflicts, vec![PathBuf::from("d")]);
    assert_eq!(
        fs::read_to_string(l.workspace.join("d/a.txt")).unwrap(),
        "host"
    );

    // Without the host edit the removal goes ahead.
    let l = layers("remove-clean");
    write(&l.workspace.join("d/a.txt"), "one");
    write(&l.upper.join("d/a.txt"), "two");
    let mut record = Record::new();
    sync_twice(&l, &mut record);
    fs::remove_dir_all(l.upper.join("d")).unwrap();
    whiteout(&l.upper.join("d"));
    let synced = sync_twice(&l, &mut record);
    assert_eq!(synced.applied, vec![PathBuf::from("d")]);
    assert!(!l.workspace.join("d").exists());
    assert!(!record.contains_key(Path::new("d/a.txt")));
}

#[test]
fn a_file_swapped_for_a_link_in_the_upper_layer_is_never_read_through_it() {
    let l = layers("swap");
    let secret = l.upper.with_file_name("host-secret.txt");
    write(&secret, "synthetic-secret");
    std::os::unix::fs::symlink(&secret, l.upper.join("notes.txt")).unwrap();
    let change = Change {
        relative: PathBuf::from("notes.txt"),
        kind: Kind::File,
    };
    // Classified as a file, then swapped for a link before the read.
    assert!(wanted(&change, &l.upper).is_err());
    assert!(apply_change(&change, &l.upper, &l.workspace).is_err());
    assert!(!l.workspace.join("notes.txt").exists());
    // A link in a parent component is refused the same way.
    fs::create_dir_all(l.upper.with_file_name("elsewhere")).unwrap();
    write(
        &l.upper.with_file_name("elsewhere/inner.txt"),
        "synthetic-secret",
    );
    std::os::unix::fs::symlink(l.upper.with_file_name("elsewhere"), l.upper.join("sub")).unwrap();
    assert!(open_beneath(&l.upper, Path::new("sub/inner.txt")).is_err());
    write(&l.upper.join("real/inner.txt"), "fine");
    assert!(open_beneath(&l.upper, Path::new("real/inner.txt")).is_ok());
}

fn now_ns() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    )
    .unwrap()
}

#[test]
fn a_host_edit_before_the_first_sync_is_a_conflict() {
    let l = layers("baseline");
    write(&l.workspace.join("notes.txt"), "before");
    write(&l.workspace.join("other.txt"), "before");
    let started = now_ns();
    std::thread::sleep(std::time::Duration::from_millis(20));
    // The host edits one file after the session starts; the envelope
    // changes both.
    write(&l.workspace.join("notes.txt"), "host");
    write(&l.upper.join("notes.txt"), "envelope");
    write(&l.upper.join("other.txt"), "envelope");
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
    assert_eq!(checked.applied, vec![PathBuf::from("other.txt")]);
    assert_eq!(
        fs::read_to_string(l.workspace.join("notes.txt")).unwrap(),
        "host"
    );
}

#[test]
fn a_host_edit_after_the_check_is_never_replaced() {
    let l = layers("guarded");
    write(&l.workspace.join("notes.txt"), "one");
    write(&l.upper.join("notes.txt"), "two");
    let live = state(&l.workspace.join("notes.txt")).unwrap();
    // The host writes after the sync compared the live file.
    write(&l.workspace.join("notes.txt"), "host");
    let change = Change {
        relative: PathBuf::from("notes.txt"),
        kind: Kind::File,
    };
    assert!(
        apply_guarded(&change, &l.upper, &l.workspace, &live, &Record::new(), None)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        fs::read_to_string(l.workspace.join("notes.txt")).unwrap(),
        "host"
    );
    let names: Vec<_> = fs::read_dir(&l.workspace).unwrap().collect();
    assert_eq!(names.len(), 1, "nothing is left beside the file");
    // Unchanged, the same change goes ahead.
    let live = state(&l.workspace.join("notes.txt")).unwrap();
    assert!(
        apply_guarded(&change, &l.upper, &l.workspace, &live, &Record::new(), None)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        fs::read_to_string(l.workspace.join("notes.txt")).unwrap(),
        "two"
    );
    assert_eq!(fs::read_dir(&l.workspace).unwrap().count(), 1);
}

#[test]
fn changes_below_a_waiting_path_and_late_writes_are_pending() {
    let l = layers("pending");
    write(&l.upper.join("d/a.txt"), "one");
    let mut record = Record::new();
    sync_twice(&l, &mut record);
    // The host removes `d`; the envelope adds a file inside it.
    fs::remove_dir_all(l.workspace.join("d")).unwrap();
    write(&l.upper.join("d/b.txt"), "two");
    let synced = sync_twice(&l, &mut record);
    assert!(synced.pending.contains(&PathBuf::from("d/b.txt")));

    // A path written after the check is left for the next sync.
    let l = layers("late");
    let mut record = Record::new();
    write(&l.upper.join("first.txt"), "one");
    let checked = sync(&l.upper, &l.workspace, &[], &mut record, None, None).unwrap();
    write(&l.upper.join("late.txt"), "two");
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
    assert_eq!(synced.pending, vec![PathBuf::from("late.txt")]);
}

#[cfg(target_os = "linux")]
#[test]
fn a_name_that_is_not_utf8_is_held() {
    use std::os::unix::ffi::OsStrExt;
    let l = layers("utf8");
    let name = std::ffi::OsStr::from_bytes(b"\xff.txt");
    fs::write(l.upper.join(name), "x").unwrap();
    let mut record = Record::new();
    let synced = sync_twice(&l, &mut record);
    assert_eq!(synced.held, vec![PathBuf::from(name)]);
    assert!(!l.workspace.join(name).exists());
}

#[test]
fn an_applied_file_and_link_report_the_state_they_installed() {
    let l = layers("installed");
    write(&l.upper.join("notes.txt"), "synthetic body");
    std::os::unix::fs::symlink("notes.txt", l.upper.join("alias")).unwrap();
    for (name, kind) in [("notes.txt", Kind::File), ("alias", Kind::Symlink)] {
        let change = Change {
            relative: PathBuf::from(name),
            kind,
        };
        let installed = apply_change(&change, &l.upper, &l.workspace).unwrap();
        assert_eq!(installed, Some(state(&l.workspace.join(name)).unwrap()));
    }
    // A host edit after the copy reads as a change from the recorded state.
    let mut record = Record::new();
    write(&l.upper.join("later.txt"), "session copy");
    sync_twice(&l, &mut record);
    let recorded = record.get(Path::new("later.txt")).cloned().unwrap();
    write(&l.workspace.join("later.txt"), "host copy");
    assert_ne!(state(&l.workspace.join("later.txt")).unwrap(), recorded);
}

#[cfg(target_os = "linux")]
#[test]
fn a_replaced_directory_keeps_a_child_the_envelope_recreated_unchanged() {
    let l = layers("replace-same");
    write(&l.upper.join("d/a.txt"), "one");
    let mut record = Record::new();
    sync_twice(&l, &mut record);
    fs::rename(l.upper.join("d"), l.upper.with_file_name("old-same-d")).unwrap();
    opaque(&l.upper.join("d"));
    write(&l.upper.join("d/a.txt"), "one");
    let synced = sync_twice(&l, &mut record);
    assert!(synced.applied.contains(&PathBuf::from("d")));
    assert!(synced.applied.contains(&PathBuf::from("d/a.txt")));
    assert!(synced.pending.is_empty());
    assert_eq!(
        fs::read_to_string(l.workspace.join("d/a.txt")).unwrap(),
        "one"
    );
    assert_eq!(sync_twice(&l, &mut record), Synced::default());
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
    assert!(
        apply_guarded(&change, &l.upper, &l.workspace, &live, &record, None)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        fs::read_to_string(l.workspace.join("d/a.txt")).unwrap(),
        "new"
    );
}

#[path = "workspace_overlay_session_recovery_tests.rs"]
mod recovery;
