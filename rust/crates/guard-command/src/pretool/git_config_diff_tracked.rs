//! Which `git diff` spellings clean only tracked files.
//!
//! A working-tree comparison runs a configured clean filter over the files it
//! re-examines, and Git only ever re-examines files the index tracks:
//! `git diff`, `git diff <commit>` and `git diff <commit> -- <path>` all walk
//! the index, and an untracked file never appears in their output. The one
//! exception is a comparison of two files on disk. Git starts it for
//! `--no-index`, and also on its own when exactly two words follow the option
//! block and either of them lies outside the work tree, so that spelling
//! still asks about every path.

/// Whether `git diff` with these `arguments` (the words after `diff`) cleans
/// tracked files only.
pub(super) fn diff_cleans_tracked_only(arguments: &[String]) -> bool {
    if arguments.iter().any(|argument| argument == "--no-index") {
        return false;
    }
    // Git's own check: the words left after the first one that is not an
    // option, or after `--`, whichever comes first.
    let mut operands = arguments.len();
    for (index, argument) in arguments.iter().enumerate() {
        if argument == "--" {
            operands = index + 1;
            break;
        }
        if !argument.starts_with('-') {
            operands = index;
            break;
        }
    }
    let operands = &arguments[operands..];
    operands.len() != 2 || operands.iter().all(|operand| inside_work_tree(operand))
}

/// A word that names a path below the caller's directory however Git reads
/// it. Anything else, including a revision with a `:` or a `~` that could
/// be a path elsewhere, is treated as possibly outside.
fn inside_work_tree(word: &str) -> bool {
    !word.is_empty()
        && !word.starts_with(['/', '~'])
        && !word.contains(['\\', ':'])
        && word.split('/').all(|component| component != "..")
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_a_two_path_spelling_can_leave_the_work_tree() {
        use super::diff_cleans_tracked_only as tracked;
        let words = |text: &str| text.split(' ').map(str::to_owned).collect::<Vec<_>>();
        for spelling in [
            "--stat",
            "HEAD",
            "origin/main -- app src",
            "main HEAD",
            "origin/main..HEAD",
            "-- app src",
            "HEAD~1 -- ../app/a.ts src lib",
        ] {
            assert!(tracked(&words(spelling)), "{spelling}");
        }
        for spelling in [
            "--no-index a b",
            "../a b",
            "a /etc/hosts",
            "-- a ~/b",
            "-S x ../y",
            "a C:\\b",
            "HEAD:a b",
        ] {
            assert!(!tracked(&words(spelling)), "{spelling}");
        }
    }
}
