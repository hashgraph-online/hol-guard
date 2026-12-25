use super::*;
use crate::restricted_linux_launch::paths::{collect_system_with_candidates, walk};
use crate::restricted_linux_launch::sealed_folders::{Shared, Trust};
use guard_command::secret_path_walk::SecretPathWalk;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

/// A folder with more subtrees than threads, the root of the test and its canonical path.
fn tree() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    for unit in 0..WALKERS * 3 {
        for file in 0..3 {
            let folder = root.join(format!("unit-{unit:02}/part-{file}"));
            fs::create_dir_all(&folder).unwrap();
            fs::write(folder.join("file.txt"), "synthetic").unwrap();
        }
    }
    fs::write(root.join("alone.txt"), "synthetic").unwrap();
    (directory, root)
}

fn units(root: &Path, unit_limit: usize, deadline: Instant) -> HashMap<CString, Unit> {
    walked(root, unit_limit, deadline).units
}

fn walked(root: &Path, unit_limit: usize, deadline: Instant) -> Ahead {
    walked_within(root, 1_000, unit_limit, deadline)
}

fn walked_within(root: &Path, limit: usize, unit_limit: usize, deadline: Instant) -> Ahead {
    let (records, trust) = (Mutex::new(Shared::default()), Trust::default());
    let tally = |path: &Path, metadata: &fs::Metadata, names| {
        Tally::new(&trust, path, metadata, None, names, (0, 0))
    };
    let folder = File::open(root).unwrap();
    let folder = Frame::new(root.to_path_buf(), folder, 1_000, soon(), tally).unwrap();
    let bounds = Bounds {
        limit,
        deadline,
        lenient_depth: 1,
        unit_limit,
        required: &[],
        records: &records,
        beside: false,
        trust: &trust,
        secrets: &SecretPathWalk::new(root),
    };
    ahead(&folder, &bounds)
}

/// The walk that takes subtrees over finds what one walk in line finds, in the same order.
#[test]
fn a_folder_walked_in_parts_is_the_folder_walked_in_line() {
    let (_directory, root) = tree();
    fs::write(root.join("unit-03/.env"), "synthetic").unwrap();
    fs::create_dir(root.join("unit-04/.ssh")).unwrap();
    fs::write(root.join("unit-04/.ssh/config"), "synthetic").unwrap();
    fs::hard_link(root.join("alone.txt"), root.join("unit-05/second")).unwrap();
    std::os::unix::fs::symlink("part-0/file.txt", root.join("unit-06/link")).unwrap();
    let parts = collect_system_with_candidates(&root, 1_000, soon(), 1, 1_000, &[]).unwrap();
    let line = walk(&root, 1_000, soon(), 0, 1_000, &[], &Mutex::default()).unwrap();
    assert_eq!(parts, line);
    assert_eq!(
        parts.0.len(),
        WALKERS * 3 * 3,
        "the credentials and both linked names stay out"
    );
    assert_eq!(units(&root, 1_000, soon()).len(), WALKERS * 3);
}

/// The subtrees fit one by one. Together they do not, so the last ones are left out.
#[test]
fn subtrees_that_fit_alone_still_share_the_limit_of_the_folder() {
    let (_directory, root) = tree();
    // Every subtree has six entries, and the folder itself one more file.
    let all = WALKERS * 3 * 7 + 1;
    let granted = |limit, required: &[PathBuf]| {
        collect_system_with_candidates(&root, limit, soon(), 1, 1_000, required)
            .map(|found| found.0.len())
    };
    assert_eq!(granted(all, &[]), Ok(WALKERS * 3 * 3 + 1));
    assert_eq!(granted(all - 1, &[]), Ok((WALKERS * 3 - 1) * 3 + 1));
    // The walk goes through a folder backwards, so its first subtree is the one without room.
    let last = root.join("unit-00/part-0/file.txt");
    assert!(granted(all, std::slice::from_ref(&last)).is_ok());
    assert!(granted(all - 1, &[last]).is_err());
}

#[test]
fn a_subtree_that_is_not_complete_is_left_to_the_walk_of_the_folder() {
    let (_directory, root) = tree();
    for index in 0..10 {
        fs::write(root.join(format!("unit-01/part-0/{index}")), "synthetic").unwrap();
    }
    let found = units(&root, 6, soon());
    assert_eq!(found.len(), WALKERS * 3 - 1);
    assert!(!found.contains_key(c"unit-01"));
    assert!(!found.contains_key(c"alone.txt"));
    assert!(units(&root, 6, Instant::now()).is_empty(), "out of time");
}

/// Once the time is up no thread looks at another entry, however many are left.
#[test]
fn a_walk_that_is_out_of_time_leaves_the_other_entries_alone() {
    let (_directory, root) = tree();
    assert!(walked(&root, 100, soon()).asked > WALKERS * 3);
    assert!(walked(&root, 100, Instant::now()).asked <= WALKERS);
}

/// The threads do not collect every subtree of a folder that is far past its own limit.
#[test]
fn the_threads_stop_once_they_hold_more_than_the_folder_may() {
    let (_directory, root) = tree();
    // Every subtree has six entries. Each thread may finish the one it is walking.
    let held = walked_within(&root, 6, 100, soon()).units.len();
    assert!((2..=1 + WALKERS).contains(&held), "{held}");
    assert_eq!(walked(&root, 100, soon()).units.len(), WALKERS * 3);
}

/// The bound on checked package files is spent in the order of the folder, never by the threads.
#[test]
fn package_files_are_left_to_the_walk_of_the_folder() {
    let (_directory, root) = tree();
    let site = root.join("unit-02/lib/python3.12/site-packages/sample");
    fs::create_dir_all(&site).unwrap();
    fs::write(site.join("core.py"), "VALUE = 1\n").unwrap();
    fs::hard_link(site.join("core.py"), root.join("store.py")).unwrap();
    assert!(units(&root, 100, soon()).contains_key(c"unit-02"));
    fs::write(root.join("unit-02/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    let found = units(&root, 100, soon());
    assert!(!found.contains_key(c"unit-02"));
    assert_eq!(found.len(), WALKERS * 3 - 1);
}

/// A subtree that is too large is counted once. It is dropped as before, and one that the run
/// cannot do without still fails the walk.
#[test]
fn a_subtree_that_is_too_large_is_not_counted_again() {
    use crate::restricted_linux_launch::subtree_size::COUNTED;
    let (_directory, root) = tree();
    for index in 0..10 {
        fs::write(root.join(format!("unit-01/part-0/{index}")), "synthetic").unwrap();
    }
    let granted =
        |required: &[PathBuf]| collect_system_with_candidates(&root, 1_000, soon(), 1, 6, required);
    COUNTED.take();
    let (grants, _) = granted(&[]).unwrap();
    assert_eq!(COUNTED.take(), Vec::<PathBuf>::new());
    assert_eq!(grants.len(), (WALKERS * 3 - 1) * 3 + 1);
    let dropped = root.join("unit-01");
    assert!(grants.iter().all(|(path, ..)| !path.starts_with(&dropped)));
    assert!(granted(&[dropped.join("part-0/file.txt")]).is_err());
}

/// The count holds for the folder it was made of, not for another one under its name.
#[test]
fn a_count_does_not_carry_over_to_another_folder_of_that_name() {
    let mut ahead = Ahead::default();
    ahead.oversize.insert(c"unit".to_owned(), (1, 2));
    assert!(ahead.too_large(c"unit", (1, 2)));
    assert!(!ahead.too_large(c"unit", (1, 3)));
    assert!(!ahead.too_large(c"other", (1, 2)));
}
