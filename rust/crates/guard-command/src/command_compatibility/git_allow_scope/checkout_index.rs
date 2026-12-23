//! When `git checkout-index` writes only into the work tree.

/// Long options of `git checkout-index` that keep every file it writes at
/// its own path in the work tree. `--prefix` is the one option that sends
/// the files somewhere else, and Git accepts any unambiguous prefix of a long
/// option, so a long option is admitted only when spelled in full.
const WORK_TREE_OPTIONS: &[&str] = &[
    "--all",
    "--force",
    "--index",
    "--quiet",
    "--no-create",
    "--temp",
    "--stdin",
    "--ignore-skip-worktree-bits",
];

/// Short options with the same meaning: `-a`, `-f`, `-u`, `-q`, `-n` and
/// `-z`, alone or clustered.
const WORK_TREE_SHORT: &str = "afuqnz";

/// Whether `git checkout-index ARGUMENTS` writes each file only at its own
/// path in the work tree, the same work `git restore` or `git checkout --`
/// does. Git refuses an index path that leaves the work tree, enters `.git`
/// or crosses a symbolic link, so the paths themselves need no screen.
/// `--prefix` (any spelling), an unknown option or an option this list does
/// not name keeps the review.
pub(crate) fn writes_work_tree_only(arguments: &[String]) -> bool {
    let mut options = true;
    arguments.iter().all(|argument| {
        if !options || !argument.starts_with('-') || argument == "-" {
            return true;
        }
        if argument == "--" {
            options = false;
            return true;
        }
        if let Some(stage) = argument.strip_prefix("--stage=") {
            return matches!(stage, "1" | "2" | "3" | "all");
        }
        if argument.starts_with("--") {
            return WORK_TREE_OPTIONS.contains(&argument.as_str());
        }
        argument[1..]
            .chars()
            .all(|flag| WORK_TREE_SHORT.contains(flag))
    })
}
