use std::collections::BTreeMap;
use std::fs;
use std::os::fd::AsFd;
use std::time::Duration;

use crate::capture::clones_between;
use crate::record::{decode, Origin, Prior};
use crate::restore::{restore, Selection};
use crate::snapshot::Snapshot;
use crate::store::Journal;
use crate::trees::tree_of;
use crate::Budget;

/// Each kept file's path and blob name, by path.
fn blobs(journal: &Journal, call: &str) -> BTreeMap<String, String> {
    let (_, record) = journal.find_call(call).unwrap().unwrap();
    record
        .entries
        .into_iter()
        .filter_map(|kept| match kept.prior {
            Prior::File { blob, .. } => Some((
                String::from_utf8(decode(&kept.path).unwrap()).unwrap(),
                blob,
            )),
            _ => None,
        })
        .collect()
}

fn workspace() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src/nested")).unwrap();
    fs::write(root.path().join("src/lib.rs"), "fn a() {}\n").unwrap();
    fs::write(root.path().join("src/nested/mod.rs"), "mod b;\n").unwrap();
    fs::write(root.path().join("README.md"), "readme\n").unwrap();
    root
}

/// Whether captures from `root` into the journal under `home` clone trees.
fn clones(root: &tempfile::TempDir, home: &tempfile::TempDir) -> bool {
    clones_between(root.path(), home.path())
}

fn restore_call(journal: &Journal, call: String) {
    restore(journal, &Selection::Call(call), Budget::default()).unwrap();
}

#[test]
fn a_workspace_with_nothing_left_out_is_cloned_as_one_tree() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    let kept = blobs(&journal, snapshot.call());
    assert_eq!(kept.len(), 3, "{kept:?}");
    if clones(&root, &home) {
        let trees: Vec<Option<&str>> = kept.values().map(|blob| tree_of(blob)).collect();
        assert!(
            trees.iter().all(|tree| *tree == trees[0] && tree.is_some()),
            "{kept:?}"
        );
    }
    fs::write(root.path().join("src/nested/mod.rs"), "changed\n").unwrap();
    let call = snapshot.settle().unwrap().unwrap();
    assert_eq!(
        blobs(&journal, &call).keys().collect::<Vec<_>>(),
        ["src/nested/mod.rs"]
    );
    restore_call(&journal, call);
    assert_eq!(
        fs::read_to_string(root.path().join("src/nested/mod.rs")).unwrap(),
        "mod b;\n"
    );
}

#[test]
fn a_directory_holding_a_left_out_cache_keeps_its_own_files_one_by_one() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    fs::create_dir_all(root.path().join("node_modules/left-pad")).unwrap();
    fs::write(root.path().join("node_modules/left-pad/index.js"), "x").unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    let kept = blobs(&journal, snapshot.call());
    assert!(
        !kept.contains_key("node_modules/left-pad/index.js"),
        "{kept:?}"
    );
    // The root holds the cache, so its own file is kept by itself.
    assert_eq!(tree_of(&kept["README.md"]), None, "{kept:?}");
    if clones(&root, &home) {
        let src = tree_of(&kept["src/lib.rs"]);
        assert!(src.is_some(), "{kept:?}");
        assert_eq!(tree_of(&kept["src/nested/mod.rs"]), src, "{kept:?}");
    }
    fs::remove_dir_all(root.path().join("src")).unwrap();
    fs::write(root.path().join("README.md"), "changed\n").unwrap();
    let call = snapshot.settle().unwrap().unwrap();
    restore_call(&journal, call);
    assert_eq!(
        fs::read_to_string(root.path().join("src/nested/mod.rs")).unwrap(),
        "mod b;\n"
    );
    assert_eq!(
        fs::read_to_string(root.path().join("README.md")).unwrap(),
        "readme\n"
    );
}

#[test]
fn a_tree_no_kept_file_names_is_removed_when_the_run_settles() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    fs::write(root.path().join("created.txt"), "new\n").unwrap();
    let call = snapshot.settle().unwrap().unwrap();
    assert!(blobs(&journal, &call).is_empty());
    let (digest, _) = journal.find_call(&call).unwrap().unwrap();
    let kept_blobs = journal
        .sessions_dir()
        .join(digest)
        .join(&call)
        .join("blobs");
    assert_eq!(fs::read_dir(kept_blobs).unwrap().count(), 0);
}

/// Thousands of files, as in any real repository, used to cost one clone
/// each and outran the time budget, so the run was held with no way to
/// approve it.
#[test]
fn a_workspace_of_thousands_of_files_fits_a_short_time_budget() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    if !clones(&root, &home) {
        return;
    }
    for dir in 0..24 {
        let dir = root.path().join(format!("pkg/d{dir}"));
        fs::create_dir_all(&dir).unwrap();
        for file in 0..250 {
            fs::write(dir.join(format!("f{file}.txt")), "x\n").unwrap();
        }
    }
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let budget = Budget {
        time: Duration::from_millis(2500),
        ..Budget::default()
    };
    let snapshot = Snapshot::take(writer, budget).unwrap();
    fs::write(root.path().join("pkg/d7/f9.txt"), "changed\n").unwrap();
    let call = snapshot.settle().unwrap().unwrap();
    restore_call(&journal, call);
    assert_eq!(
        fs::read_to_string(root.path().join("pkg/d7/f9.txt")).unwrap(),
        "x\n"
    );
}

/// Two packages each holding a left-out cache: neither package is clean,
/// so neither cache is cloned with it.
#[test]
fn a_cache_in_a_second_package_is_not_cloned_with_it() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    for package in ["a", "b"] {
        let cache = root.path().join(format!("pkgs/{package}/node_modules/dep"));
        fs::create_dir_all(&cache).unwrap();
        fs::write(cache.join("index.js"), "x").unwrap();
        fs::write(root.path().join(format!("pkgs/{package}/main.js")), "m").unwrap();
    }
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    let kept = blobs(&journal, snapshot.call());
    for package in ["a", "b"] {
        let main = &kept[&format!("pkgs/{package}/main.js")];
        assert_eq!(tree_of(main), None, "{kept:?}");
    }
    let (digest, _) = journal.find_call(snapshot.call()).unwrap().unwrap();
    let kept_blobs = journal
        .sessions_dir()
        .join(digest)
        .join(snapshot.call())
        .join("blobs");
    let cloned_cache = walk_names(&kept_blobs)
        .into_iter()
        .any(|name| name == "index.js");
    assert!(!cloned_cache, "a left-out cache was cloned");
}

/// A tree that stays because one of its files changed keeps only that file.
#[test]
fn a_kept_tree_keeps_only_the_files_the_record_names() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    if !clones(&root, &home) {
        return;
    }
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    fs::write(root.path().join("src/nested/mod.rs"), "changed\n").unwrap();
    let call = snapshot.settle().unwrap().unwrap();
    let (digest, _) = journal.find_call(&call).unwrap().unwrap();
    let kept_blobs = journal
        .sessions_dir()
        .join(digest)
        .join(&call)
        .join("blobs");
    let mut files = walk_names(&kept_blobs);
    files.sort();
    assert_eq!(files, ["mod.rs"]);
    restore_call(&journal, call);
    assert_eq!(
        fs::read_to_string(root.path().join("src/nested/mod.rs")).unwrap(),
        "mod b;\n"
    );
}

/// The names of every file under `dir`.
fn walk_names(dir: &std::path::Path) -> Vec<String> {
    let mut names = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                pending.push(entry.path());
            } else {
                names.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
    }
    names
}

/// A clone keeps a read-only directory read-only, and the journal could not
/// remove its files, so it is kept one file at a time.
#[test]
fn a_read_only_directory_is_kept_file_by_file() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let locked = root.path().join("locked");
    fs::create_dir(&locked).unwrap();
    fs::write(locked.join("frozen.txt"), "frozen\n").unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default());
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    let snapshot = snapshot.unwrap();
    let kept = blobs(&journal, snapshot.call());
    assert_eq!(tree_of(&kept["locked/frozen.txt"]), None, "{kept:?}");
    if clones(&root, &home) {
        assert!(tree_of(&kept["src/lib.rs"]).is_some(), "{kept:?}");
    }
}

/// The root of a full capture keeps the same clone restriction as its children.
#[test]
fn a_read_only_root_is_kept_file_by_file() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o555)).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default());
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let snapshot = snapshot.unwrap();
    let kept = blobs(&journal, snapshot.call());
    assert_eq!(tree_of(&kept["README.md"]), None, "{kept:?}");
    if clones(&root, &home) {
        assert!(tree_of(&kept["src/lib.rs"]).is_some(), "{kept:?}");
    }
    assert_eq!(snapshot.settle().unwrap(), None);
    assert!(journal.sessions().unwrap().is_empty());
}

/// A directory with no file under it is not cloned: no kept file would name
/// that tree, so nothing would remove it.
#[test]
fn a_directory_without_files_is_not_cloned() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    fs::create_dir_all(root.path().join("empty/inner")).unwrap();
    fs::create_dir_all(root.path().join("node_modules/dep")).unwrap();
    fs::write(root.path().join("node_modules/dep/index.js"), "x").unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    let kept = blobs(&journal, snapshot.call());
    let named: std::collections::BTreeSet<&str> =
        kept.values().filter_map(|blob| tree_of(blob)).collect();
    let (digest, _) = journal.find_call(snapshot.call()).unwrap().unwrap();
    let kept_blobs = journal
        .sessions_dir()
        .join(digest)
        .join(snapshot.call())
        .join("blobs");
    let on_disk = fs::read_dir(kept_blobs)
        .unwrap()
        .filter(|entry| entry.as_ref().unwrap().file_type().unwrap().is_dir())
        .count();
    assert_eq!(on_disk, named.len(), "{kept:?}");
}

#[test]
fn a_staging_clone_must_match_every_planned_entry() {
    use crate::capture::Capture;
    use crate::record::encode;
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    fs::create_dir(root.path().join("sub")).unwrap();
    fs::write(root.path().join("sub/file"), "abc").unwrap();
    let at_root = crate::at::open_root(&fs::canonicalize(root.path()).unwrap()).unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let clone = writer.blobs_dir().join("t0");
    fs::create_dir_all(clone.join("sub")).unwrap();
    fs::write(clone.join("sub/file"), "abc").unwrap();
    std::os::unix::fs::symlink("sub/file", clone.join("link")).unwrap();
    let capture = Capture::new(&mut writer, root.path(), Budget::default()).unwrap();
    let mut plan = super::Plan::new(0);
    plan.dir(b"sub", 0, Prior::Dir { mode: 0o755 });
    plan.file(b"sub/file", 0o644, 3);
    plan.link(
        b"link",
        Prior::Link {
            target: encode(b"sub/file"),
        },
    );
    let trees = std::collections::HashMap::from([(Vec::new(), "t0".to_owned())]);
    assert!(plan.verify_trees(&capture, &trees, at_root.as_fd()).is_ok());
    fs::write(clone.join("unplanned"), "extra").unwrap();
    assert!(plan
        .verify_trees(&capture, &trees, at_root.as_fd())
        .is_err());
    fs::remove_file(clone.join("unplanned")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(clone.join("sub/file")).unwrap().permissions();
    fs::set_permissions(clone.join("sub/file"), fs::Permissions::from_mode(0o200)).unwrap();
    assert!(plan
        .verify_trees(&capture, &trees, at_root.as_fd())
        .is_err());
    fs::set_permissions(clone.join("sub/file"), mode).unwrap();
    fs::write(clone.join("sub/file"), "wrong length").unwrap();
    assert!(plan
        .verify_trees(&capture, &trees, at_root.as_fd())
        .is_err());
    fs::remove_file(clone.join("sub/file")).unwrap();
    assert!(plan
        .verify_trees(&capture, &trees, at_root.as_fd())
        .is_err());
    // Gone from the workspace too: it went before the clone was made.
    fs::remove_file(root.path().join("sub/file")).unwrap();
    let gone = plan
        .verify_trees(&capture, &trees, at_root.as_fd())
        .unwrap();
    assert_eq!(
        gone,
        std::collections::HashSet::from([b"sub/file".to_vec()])
    );
    std::os::unix::fs::symlink("elsewhere", clone.join("sub/file")).unwrap();
    assert!(plan
        .verify_trees(&capture, &trees, at_root.as_fd())
        .is_err());
}

/// A file can go between the listing that named it and the copy. Nothing is
/// kept of it, and the rest of the capture stands.
#[test]
fn a_file_gone_before_its_copy_is_left_out_of_the_record() {
    use crate::capture::Capture;
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let at_root = crate::at::open_root(&fs::canonicalize(root.path()).unwrap()).unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let mut capture = Capture::new(&mut writer, root.path(), Budget::default()).unwrap();
    let mut plan = super::Plan::new(0);
    plan.partial(b"");
    plan.dir(b"src", 0, Prior::Dir { mode: 0o755 });
    plan.partial(b"src");
    plan.file(b"src/gone.rs", 0o644, 3);
    plan.file(b"src/lib.rs", 0o644, 10);
    let gone = plan.keep(&mut capture, at_root.as_fd()).unwrap();
    assert_eq!(
        gone,
        std::collections::HashSet::from([b"src/gone.rs".to_vec()])
    );
    let kept: Vec<_> = writer
        .entries()
        .iter()
        .map(|kept| kept.path.clone())
        .collect();
    assert_eq!(
        kept,
        [
            crate::record::encode(b"src"),
            crate::record::encode(b"src/lib.rs")
        ]
    );
}

/// The clone is checked by stat, which an access list does not show, so the
/// clone call itself has to refuse a file the list keeps from being read. The
/// capture then fails instead of promising a restore it could not do.
#[cfg(target_os = "macos")]
#[test]
fn a_file_an_access_list_keeps_unread_fails_the_capture() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let denied = root.path().join("src/lib.rs");
    let chmod = |arguments: &[&str]| {
        let status = std::process::Command::new("/bin/chmod")
            .args(arguments)
            .arg(&denied)
            .status()
            .unwrap();
        assert!(status.success());
    };
    chmod(&["+a", "everyone deny read"]);
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default());
    let refused = fs::read(&denied).is_err();
    chmod(&["-N"]);
    assert!(refused, "the access list did not apply");
    assert!(snapshot.is_err());
}
