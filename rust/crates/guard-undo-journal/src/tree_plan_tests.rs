use std::collections::BTreeMap;
use std::fs;
use std::time::Duration;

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
    if cfg!(target_os = "macos") {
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
    if cfg!(target_os = "macos") {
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
    if !cfg!(target_os = "macos") {
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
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
    if !cfg!(target_os = "macos") {
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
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
