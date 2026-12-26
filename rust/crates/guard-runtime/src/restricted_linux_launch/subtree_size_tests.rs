use super::*;
use std::fs;
use std::time::Duration;

fn count(root: &Path, limit: usize) -> bool {
    let deadline = Instant::now() + Duration::from_secs(30);
    let file = File::open(root).unwrap();
    exceeds(&file, root, limit, deadline, |_, name| name == ".ssh").unwrap()
}

#[test]
fn a_subtree_is_counted_with_everything_below_it() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("a/b")).unwrap();
    for name in ["one", "a/two", "a/b/three"] {
        fs::write(root.path().join(name), b"").unwrap();
    }
    // Two folders and three files.
    assert!(count(root.path(), 4));
    assert!(!count(root.path(), 5));
}

#[test]
fn a_folder_the_walk_does_not_enter_and_a_linked_folder_add_one_entry_each() {
    let root = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join(".ssh")).unwrap();
    for name in ["x", "y", "z"] {
        fs::write(root.path().join(".ssh").join(name), b"").unwrap();
        fs::write(elsewhere.path().join(name), b"").unwrap();
    }
    std::os::unix::fs::symlink(elsewhere.path(), root.path().join("linked")).unwrap();
    assert!(count(root.path(), 1));
    assert!(!count(root.path(), 2));
}

#[test]
fn a_spent_deadline_stops_the_count() {
    let root = tempfile::tempdir().unwrap();
    let file = File::open(root.path()).unwrap();
    assert!(exceeds(&file, root.path(), 1, Instant::now(), |_, _| false).is_err());
}

#[test]
fn a_deadline_that_passes_inside_one_folder_stops_the_count_there() {
    let root = tempfile::tempdir().unwrap();
    for name in ["a", "b", "c"] {
        fs::create_dir(root.path().join(name)).unwrap();
    }
    let file = File::open(root.path()).unwrap();
    let deadline = Instant::now() + Duration::from_millis(200);
    let asked = std::cell::Cell::new(0);
    let answer = exceeds(&file, root.path(), 9, deadline, |_, _| {
        asked.set(asked.get() + 1);
        std::thread::sleep(Duration::from_millis(250));
        true
    });
    assert!(answer.is_err());
    assert_eq!(asked.get(), 1);
}

/// Counted by several threads, a subtree has the size that one thread finds.
#[test]
fn a_subtree_has_the_same_size_for_one_thread_and_for_several() {
    let root = tempfile::tempdir().unwrap();
    for outer in 0..MINIMUM_FOLDERS * 2 {
        let folder = root.path().join(format!("{outer}"));
        fs::create_dir_all(folder.join("deep/.ssh")).unwrap();
        for file in ["deep/one", "deep/.ssh/two"] {
            fs::write(folder.join(file), b"").unwrap();
        }
    }
    let file = File::open(root.path()).unwrap();
    let soon = Instant::now() + Duration::from_secs(30);
    let shared = |limit, deadline| {
        let skipped = |_: &Path, name: &str| name == ".ssh";
        exceeds_shared(&file, root.path(), limit, deadline, skipped)
    };
    // The outer folder, the inner one, its file and the folder that is not entered.
    let all = MINIMUM_FOLDERS * 2 * 4;
    for (limit, over) in [(all, false), (all - 1, true), (3, true)] {
        assert_eq!(shared(limit, soon), Ok(over));
        assert_eq!(count(root.path(), limit), over);
    }
    assert!(shared(all, Instant::now()).is_err());
}
