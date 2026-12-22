//! A glob pathspec on a tracked read narrows what the read prints.

use super::safe_git_arguments;
use crate::pretool::PathContext;

fn proven(text: &str) -> bool {
    let arguments: Vec<String> = text.split_whitespace().map(str::to_owned).collect();
    safe_git_arguments(&arguments, true, PathContext::default())
}

/// The same read without the pathspec prints every file the glob could
/// match, and that read is already proven.
#[test]
fn a_glob_pathspec_narrows_a_tracked_read() {
    for text in [
        "show HEAD -- *test*",
        "show HEAD -- docs/*.md",
        "log -p -3 -- src/*.py",
        "diff HEAD~1 -- *.rs",
        "log --patch -1 -- *migration*",
        "diff main...HEAD -- ci/gauntlet/*.ts",
        "show --stat HEAD -- app/**/*.rs",
        "diff HEAD~1 -- app/**/*.rs",
        "show HEAD -- app/*",
        "diff HEAD -- **",
        "show HEAD -- app/*/*.rs",
        "log -p -- src/*",
        "diff -- src/*",
        "show HEAD -- src/*",
        "status -- src/*",
    ] {
        assert!(proven(text), "{text}");
    }
}

/// A glob that can name a credential or key file, one that reaches past the
/// work tree or a comparison of files on disk keeps its review.
#[test]
fn a_glob_that_could_reach_a_secret_keeps_its_review() {
    for text in [
        "show HEAD -- *.env*",
        "show HEAD -- keys/*.pem",
        "log -p -- config/*.*",
        "show HEAD -- .ss?/*",
        "show HEAD -- ci/*.json",
        "diff --no-index -- a* README.md",
        "show HEAD -- *.md ../x",
        "show HEAD -- *.md ~/x",
        "show HEAD -- /etc/*.conf",
        "show HEAD *.md",
        "show HEAD -- **/.env",
        "show HEAD -- */.env*",
        "show HEAD -- **/id_rsa*",
        "diff HEAD -- .ssh/**",
        "show HEAD -- app/**/*.pem",
        "show HEAD -- **/*.*",
        "diff HEAD -- */.aws/*",
        "show HEAD -- **/credentials*",
    ] {
        assert!(!proven(text), "{text}");
    }
}
