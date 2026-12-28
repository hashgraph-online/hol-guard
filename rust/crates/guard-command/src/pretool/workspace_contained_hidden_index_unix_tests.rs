//! Hidden index entries cannot prove absence with malformed names or uncertain metadata.

use super::super::{index_path_metadata, marked_work};
use super::Bench;

#[cfg(target_os = "linux")]
#[test]
fn a_non_utf8_edit_the_index_hides_is_asked_about() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    for mark in ["--assume-unchanged", "--skip-worktree"] {
        let bench = Bench::new();
        bench.checkout("../source");
        let name = OsStr::from_bytes(b"hidden-\xff.txt");
        std::fs::write(bench.repo.join("../source").join(name), "original").unwrap();
        bench.git("../source", &["add", "-A"]);
        bench.git("../source", &["commit", "--quiet", "-m", "hidden"]);
        bench.clone("build/inner");
        assert!(!bench.asks("build"));
        bench.git(
            "build/inner",
            &[
                OsStr::new("update-index"),
                OsStr::new(mark),
                OsStr::new("--"),
                name,
            ],
        );
        std::fs::write(bench.repo.join("build/inner").join(name), "changed").unwrap();
        assert!(bench.asks("build"), "{mark}");
    }
}

#[test]
fn a_hidden_path_beneath_a_symlink_is_not_a_sparse_omission() {
    let bench = Bench::new();
    std::os::unix::fs::symlink(bench.repo.join("missing"), bench.repo.join("build/link")).unwrap();
    assert!(marked_work(b"S link/hidden\0", |name| {
        index_path_metadata(&bench.repo.join("build"), name)
    }));
    assert!(marked_work(b"S hidden\0", |name| {
        index_path_metadata(&bench.repo.join("missing"), name)
    }));
}
