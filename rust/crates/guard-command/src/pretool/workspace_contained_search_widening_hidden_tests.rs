use super::excludes_git;
use std::path::Path;

fn excluded(glob: &str) -> bool {
    excludes_git(
        Path::new("/w/.git"),
        Path::new("/w"),
        true,
        &[glob.to_owned()],
    )
}

#[test]
fn exclusion_globs_that_keep_ripgrep_out_of_git() {
    assert!(excluded(".git"));
    assert!(excluded("/.git"));
    assert!(excluded(".git/"));
    assert!(excluded("/.git/"));
    assert!(excluded(".git/**"));
    assert!(excluded("\\.git/**"));
    assert!(excluded("**/.git"));
    assert!(excluded("**/.git/**"));
    assert!(excluded("{.git,node_modules}"));
}

#[test]
fn globs_that_leave_git_searched() {
    assert!(!excluded("*.pyc"));
    assert!(!excluded(".github"));
    assert!(!excluded(".git/hooks/**"));
    assert!(!excluded("src/.git"));
    assert!(!excluded("//.git"));
    assert!(!excluded(".git//"));
    assert!(!excluded("//.git/"));
    assert!(!excluded("/.git//"));
    assert!(!excludes_git(
        Path::new("/w/.git"),
        Path::new("/w"),
        true,
        &[]
    ));
}

/// A glob that matches only some names inside `.git` leaves the rest of it,
/// `.git/config` included, searched.
#[test]
fn globs_that_match_some_names_inside_git_leave_it_searched() {
    for glob in [
        ".git/?",
        ".git/[!c]*",
        ".git/?*",
        ".git/*",
        ".git/?*x",
        "{.git/?,x}",
    ] {
        assert!(!excluded(glob), "{glob}");
    }
}

/// A nested `.git` is covered only by a glob that names it anywhere.
#[test]
fn a_nested_git_needs_a_glob_that_names_it_anywhere() {
    let nested = |glob: &str| {
        excludes_git(
            Path::new("/w/vendor/lib/.git"),
            Path::new("/w"),
            true,
            &[glob.to_owned()],
        )
    };
    assert!(nested(".git"));
    assert!(nested("**/.git"));
    assert!(!nested(".git/**"));
    assert!(!nested("/.git"));
}

/// In a linked worktree `.git` is a file; a directory-only glob skips it.
#[test]
fn a_directory_glob_does_not_exclude_a_git_file() {
    let file = |glob: &str| {
        excludes_git(
            Path::new("/w/.git"),
            Path::new("/w"),
            false,
            &[glob.to_owned()],
        )
    };
    assert!(file(".git"));
    assert!(!file(".git/"));
    assert!(!file(".git/**"));
}
