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
    let (records, trust) = (Mutex::new(Shared::default()), Trust::default());
    let tally = |path: &Path, metadata: &fs::Metadata, names| {
        Tally::new(&trust, path, metadata, None, names, (0, 0))
    };
    let folder = File::open(root).unwrap();
    let folder = Frame::new(root.to_path_buf(), folder, 1_000, soon(), tally).unwrap();
    let bounds = Bounds {
        limit: 1_000,
        deadline,
        lenient_depth: 1,
        unit_limit,
        required: &[],
        records: &records,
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
