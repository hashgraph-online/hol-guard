use std::fs;

use super::*;
use crate::capture::{keep_named, Depth, Named};
use crate::record::Origin;
use crate::restore::restore;
use crate::Budget;

fn kept(journal: &Journal, root: &Path, session: &str, path: &str) {
    let mut writer = journal.begin(session, root, Origin::Run).unwrap();
    let named = [Named {
        path: path.as_bytes().to_vec(),
        depth: Depth::Tree,
    }];
    keep_named(&mut writer, &named, Budget::default()).unwrap();
    writer.commit().unwrap();
}

#[test]
fn a_deleted_path_is_found_and_restored() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path().canonicalize().unwrap();
    fs::create_dir(root.join("docs")).unwrap();
    fs::write(root.join("docs/guide.txt"), b"old").unwrap();
    let journal = Journal::open(home.path()).unwrap();
    kept(&journal, &root, "s", "docs");
    fs::remove_dir_all(root.join("docs")).unwrap();

    // Named through a `..` and, on hosts with a linked temp directory, the
    // unresolved form.
    let named = workspace.path().join("docs/../docs/guide.txt");
    let selection = path_selection(&journal, &named).unwrap().unwrap();
    assert_eq!(
        selection,
        Selection::Path {
            root: root.clone(),
            path: b"docs/guide.txt".to_vec(),
        }
    );
    // The parent comes back too, since the restore keeps what it replaces.
    let directory = path_selection(&journal, &root.join("docs"))
        .unwrap()
        .unwrap();
    restore(&journal, &directory, Budget::default()).unwrap();
    restore(&journal, &selection, Budget::default()).unwrap();
    assert_eq!(fs::read(root.join("docs/guide.txt")).unwrap(), b"old");
}

#[test]
fn the_newest_record_wins() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path().canonicalize().unwrap();
    fs::write(root.join("notes.txt"), b"first").unwrap();
    let journal = Journal::open(home.path()).unwrap();
    kept(&journal, &root, "s", "notes.txt");
    fs::write(root.join("notes.txt"), b"second").unwrap();
    kept(&journal, &root, "s", "notes.txt");
    fs::write(root.join("notes.txt"), b"third").unwrap();
    let selection = path_selection(&journal, &root.join("notes.txt"))
        .unwrap()
        .unwrap();
    restore(&journal, &selection, Budget::default()).unwrap();
    assert_eq!(fs::read(root.join("notes.txt")).unwrap(), b"second");
}

#[test]
fn unrecorded_and_relative_paths_are_not_found() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path().canonicalize().unwrap();
    fs::write(root.join("notes.txt"), b"first").unwrap();
    let journal = Journal::open(home.path()).unwrap();
    kept(&journal, &root, "s", "notes.txt");
    assert!(path_selection(&journal, &root.join("other.txt"))
        .unwrap()
        .is_none());
    assert!(path_selection(&journal, &root).unwrap().is_none());
    assert!(path_selection(&journal, Path::new("notes.txt"))
        .unwrap()
        .is_none());
}

#[cfg(unix)]
#[test]
fn a_climb_out_of_a_link_lands_where_the_filesystem_does() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path().canonicalize().unwrap();
    fs::create_dir_all(root.join("other/subdir")).unwrap();
    fs::write(root.join("victim.txt"), b"unrelated").unwrap();
    fs::write(root.join("other/victim.txt"), b"named").unwrap();
    std::os::unix::fs::symlink(root.join("other/subdir"), root.join("link")).unwrap();
    let journal = Journal::open(home.path()).unwrap();
    kept(&journal, &root, "s", "victim.txt");

    // `link/..` is `other`, so this names `other/victim.txt`, which no record
    // holds; the record of the top-level `victim.txt` must not answer.
    assert!(path_selection(&journal, &root.join("link/../victim.txt"))
        .unwrap()
        .is_none());
    kept(&journal, &root, "s", "other/victim.txt");
    let selection = path_selection(&journal, &root.join("link/../victim.txt"))
        .unwrap()
        .unwrap();
    assert_eq!(
        selection,
        Selection::Path {
            root,
            path: b"other/victim.txt".to_vec(),
        }
    );
}
