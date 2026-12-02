use super::excludes_git;
use std::path::Path;

fn excluded(glob: &str) -> bool {
    excludes_git(Path::new("/w/.git"), Path::new("/w"), &[glob.to_owned()])
}

#[test]
fn exclusion_globs_that_keep_ripgrep_out_of_git() {
    assert!(excluded(".git"));
    assert!(excluded(".git/"));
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
    assert!(!excludes_git(Path::new("/w/.git"), Path::new("/w"), &[]));
}
