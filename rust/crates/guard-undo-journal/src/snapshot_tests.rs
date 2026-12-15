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
    let snapshot = Snapshot::take(writer, root.path(), Budget::default()).unwrap();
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
    let snapshot = Snapshot::take(writer, root.path(), Budget::default()).unwrap();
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
    let snapshot = Snapshot::take(writer, root.path(), Budget::default()).unwrap();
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
    let snapshot = Snapshot::take(writer, root.path(), Budget::default()).unwrap();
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
    assert!(Snapshot::take(writer, root.path(), budget).is_err());
    assert!(journal.sessions().unwrap().is_empty());
}
