use std::fs;
use std::os::unix::fs::PermissionsExt;

use super::{keep_named, Depth, Named};
use crate::record::{decode, Origin, Prior};
use crate::store::Journal;
use crate::{Budget, JournalError, Limit};

fn named(path: &str, depth: Depth) -> Named {
    Named {
        path: path.as_bytes().to_vec(),
        depth,
    }
}

fn priors(journal: &Journal, call: &str) -> Vec<(String, Prior)> {
    let (_, record) = journal.find_call(call).unwrap().unwrap();
    record
        .entries
        .into_iter()
        .map(|kept| {
            (
                String::from_utf8(decode(&kept.path).unwrap()).unwrap(),
                kept.prior,
            )
        })
        .collect()
}

#[test]
fn each_named_path_keeps_its_current_state() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("notes.txt"), "draft").unwrap();
    fs::set_permissions(
        root.path().join("notes.txt"),
        fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    std::os::unix::fs::symlink("notes.txt", root.path().join("latest")).unwrap();
    fs::create_dir(root.path().join("docs")).unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let paths = [
        named("notes.txt", Depth::Entry),
        named("latest", Depth::Entry),
        named("docs", Depth::Entry),
        named("new.txt", Depth::Entry),
    ];
    keep_named(&mut writer, &paths, Budget::default()).unwrap();
    let call = writer.commit().unwrap().unwrap();
    let kept = priors(&journal, &call);
    assert!(
        matches!(&kept[0], (path, Prior::File { mode: 0o640, len: 5, .. }) if path == "notes.txt")
    );
    assert_eq!(
        kept[1].1,
        Prior::Link {
            target: crate::record::encode(b"notes.txt")
        }
    );
    assert!(matches!(kept[2].1, Prior::Dir { .. }));
    assert_eq!(kept[3].1, Prior::Absent);
}

#[test]
fn a_tree_keeps_everything_under_a_directory_but_not_rebuildable_output() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("app/src")).unwrap();
    fs::create_dir_all(root.path().join("app/node_modules/left-pad")).unwrap();
    fs::write(root.path().join("app/src/main.js"), "x").unwrap();
    fs::write(root.path().join("app/node_modules/left-pad/index.js"), "x").unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    keep_named(&mut writer, &[named("app", Depth::Tree)], Budget::default()).unwrap();
    let call = writer.commit().unwrap().unwrap();
    let paths: Vec<String> = priors(&journal, &call)
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    assert!(paths.contains(&"app/src/main.js".to_owned()));
    assert!(paths.contains(&"app/node_modules".to_owned()));
    assert!(!paths.iter().any(|path| path.contains("left-pad")));
}

#[test]
fn a_path_under_a_linked_directory_is_not_read_through_the_link() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret.txt"), "x").unwrap();
    std::os::unix::fs::symlink(outside.path(), root.path().join("out")).unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    keep_named(
        &mut writer,
        &[named("out/secret.txt", Depth::Entry)],
        Budget::default(),
    )
    .unwrap();
    assert!(writer.entries().is_empty());
}

#[test]
fn a_path_that_could_leave_the_root_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let error = keep_named(
        &mut writer,
        &[named("../x", Depth::Entry)],
        Budget::default(),
    )
    .unwrap_err();
    assert!(matches!(error, JournalError::Unavailable(_)));
}

#[test]
fn a_capture_over_the_entry_budget_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    for index in 0..5 {
        fs::write(root.path().join(format!("f{index}")), "x").unwrap();
    }
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let paths: Vec<Named> = (0..5)
        .map(|index| named(&format!("f{index}"), Depth::Entry))
        .collect();
    let budget = Budget {
        entries: 3,
        ..Budget::default()
    };
    let error = keep_named(&mut writer, &paths, budget).unwrap_err();
    assert!(matches!(error, JournalError::OverBudget(Limit::Entries)));
}

#[cfg(not(target_os = "macos"))]
#[test]
fn a_capture_over_the_byte_budget_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("big"), vec![0u8; 64]).unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    let budget = Budget {
        bytes: 32,
        ..Budget::default()
    };
    let error = keep_named(&mut writer, &[named("big", Depth::Entry)], budget).unwrap_err();
    assert!(matches!(error, JournalError::OverBudget(Limit::Bytes)));
}

#[test]
fn metadata_capture_keeps_a_path_under_a_cache_named_directory() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("worktrees/node_modules")).unwrap();
    fs::write(root.path().join("worktrees/node_modules/index"), "before\n").unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let wanted = [named("worktrees/node_modules/index", Depth::Entry)];
    let mut writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    keep_named(&mut writer, &wanted, Budget::default()).unwrap();
    assert!(writer.commit().unwrap().is_none());
    let mut writer = journal.begin("s", root.path(), Origin::Run).unwrap();
    super::keep_metadata(&mut writer, &wanted, Budget::default()).unwrap();
    let call = writer.commit().unwrap().unwrap();
    let kept: Vec<String> = priors(&journal, &call)
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    assert_eq!(kept, ["worktrees/node_modules/index"]);
}
