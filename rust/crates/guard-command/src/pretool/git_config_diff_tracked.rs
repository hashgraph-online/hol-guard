//! Which `git diff` spellings clean only tracked files.
//!
//! A working-tree comparison runs a configured clean filter over the files it
//! re-examines, and Git only ever re-examines files the index tracks:
//! `git diff`, `git diff <commit>` and `git diff <commit> -- <path>` all walk
//! the index, and an untracked file never appears in their output. Two
//! spellings compare a file on disk instead. Git starts a two-file comparison
//! for `--no-index`, and on its own when exactly two words follow the option
//! block and either of them lies outside the work tree. A blob compared with
//! a path (`git diff HEAD:a.ts -- notes/b.txt`, or a blob's object name)
//! cleans that path whether or not it is tracked. Both keep the full proof.

use std::time::Instant;

/// The words to prove are not blobs when `operation` with these `arguments`
/// (the words after the operation) cleans tracked files only, or `None`.
pub(super) fn tracked_only(operation: &str, arguments: &[String]) -> Option<Vec<String>> {
    if arguments.iter().any(|argument| argument == "--no-index") {
        return None;
    }
    match operation {
        // Status and the plumbing diffs read the index or a tree-ish only.
        "status" | "diff-files" | "diff-index" => Some(Vec::new()),
        "diff" => diff_revisions(arguments),
        _ => None,
    }
}

fn diff_revisions(arguments: &[String]) -> Option<Vec<String>> {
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
    if operands.len() == 2 && !operands.iter().all(|operand| inside_work_tree(operand)) {
        return None;
    }
    // Every word before `--` may name a revision; with no `--` any may.
    let end = arguments.iter().position(|argument| argument == "--");
    let words = &arguments[..end.unwrap_or(arguments.len())];
    Some(
        words
            .iter()
            .filter(|word| !word.starts_with('-'))
            .cloned()
            .collect(),
    )
}

/// Whether every one of `words` that names an object peels to a tree, so no
/// blob is compared with a file on disk. A word Git cannot resolve is a path.
pub(super) fn no_blob_named(
    query: &super::filters::GitQuery<'_>,
    words: &[String],
    deadline: Instant,
) -> bool {
    if words.is_empty() {
        return true;
    }
    if words.len() > 64 || words.iter().any(|word| word.contains(['\n', '\r', '\0'])) {
        return false;
    }
    let mut batch = String::new();
    for word in words {
        batch.push_str(&format!("{word}\n{word}^{{tree}}\n"));
    }
    let Some(output) = (Instant::now() < deadline)
        .then(|| {
            query(
                &["cat-file", "--batch-check=%(objecttype)"],
                Some(batch.into_bytes()),
                None,
            )
        })
        .flatten()
    else {
        return false;
    };
    let Ok(text) = String::from_utf8(output) else {
        return false;
    };
    let lines: Vec<&str> = text.lines().collect();
    lines.len() == words.len() * 2
        && lines.chunks(2).all(|pair| match pair {
            [object, _] if object.ends_with(" missing") => true,
            [_, peeled] => *peeled == "tree",
            _ => false,
        })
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
        use super::diff_revisions;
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
            assert!(diff_revisions(&words(spelling)).is_some(), "{spelling}");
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
            assert!(
                super::tracked_only("diff", &words(spelling)).is_none(),
                "{spelling}"
            );
        }
    }
}
