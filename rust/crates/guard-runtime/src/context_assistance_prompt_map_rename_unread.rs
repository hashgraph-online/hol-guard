//! The project files the walk counted holding a renamed name that the rename
//! list does not name. The list covers only the files read for the note, and
//! only the rows that fit, so its title could say "the other 5 also need the
//! rename" without saying which five; an agent then renamed the files it was
//! shown and left the rest calling the old name. These files go by path
//! alone, never with their text, and only files the user's file pick leaves
//! to CIGAR are kept (`Asked::exact_in` is filtered before it gets here).
use super::super::{Asked, Blocks, File};

/// Files named by path, at most, and the length of their paths together.
const MAX_UNLISTED: usize = 12;
const MAX_UNLISTED_CHARS: usize = 1_200;

/// `found`, a rename's blocks for `word`, with a block naming the files the
/// walk counted holding `word` that no row of the blocks names. Unchanged
/// when every such file is listed or the walk kept no paths for `word`.
pub(in super::super) fn added<R>(
    (mut blocks, rewrite): (Blocks, R),
    files: &[File],
    kept: &[File],
    asked: &Asked,
    word: &str,
) -> (Blocks, R) {
    let Some(at) = (asked.exact.iter()).position(|(held, _)| held == word) else {
        return (blocks, rewrite);
    };
    let count = asked.exact[at].1;
    let paths = asked.exact_in.get(at).map_or(&[][..], Vec::as_slice);
    // A row starts with its file's path and a colon, whether it quotes the
    // line or only numbers it for a file Guard keeps out. Only the first
    // block lists the name itself; later ones list longer names holding it.
    let first = blocks.first().map_or(&[][..], |(_, rows)| rows.as_slice());
    // The line numbers after the path must follow, so a file named
    // `core.py:extra.py` does not count as `core.py`.
    let listed = |path: &str| {
        first.iter().any(|row| {
            (row.strip_prefix(path)
                .and_then(|rest| rest.strip_prefix(':')))
            .and_then(|rest| rest.split_once(':'))
            .is_some_and(|(nums, _)| {
                nums.starts_with(|c: char| c.is_ascii_digit())
                    && nums
                        .chars()
                        .all(|c| c.is_ascii_digit() || matches!(c, ',' | '-' | ' '))
            })
        })
    };
    let listed_files = (files.iter().chain(kept))
        .filter(|file| listed(file.path))
        .count();
    let unlisted: Vec<&String> = paths.iter().filter(|path| !listed(path)).collect();
    if unlisted.is_empty() {
        return (blocks, rewrite);
    }
    let (mut entries, mut length) = (Vec::new(), 0);
    for path in unlisted.iter().take(MAX_UNLISTED) {
        if length + path.len() > MAX_UNLISTED_CHARS {
            break;
        }
        length += path.len();
        entries.push((*path).clone());
    }
    // Files holding it that are neither listed nor named here: past the
    // paths the walk kept, cut for length, or outside the file pick.
    if count.saturating_sub(listed_files + entries.len()) > 0 {
        entries.push("(and more files)".to_owned());
    }
    blocks.push((
        format!("The other project files holding `{word}`:"),
        entries,
    ));
    (blocks, rewrite)
}

/// The title of a list naming `name` in `listed` of the `count` files holding
/// it. Codex, told only that the others also need the rename, renamed the
/// definition, kept the old name as an alias and left over 200 calls to it.
/// Only the name being renamed (`source`) gets the hint, and it asks for the
/// calls to change, which an alias the user asks for still allows.
pub(in super::super) fn partial_title(
    name: &str,
    listed: usize,
    count: usize,
    source: bool,
) -> String {
    let rest = count - listed;
    let hint = if source {
        format!(
            "; rename every call, not only the definition, in one script over all {count} files"
        )
    } else {
        String::new()
    };
    format!("Lines naming `{name}` in {listed} of the {count} project files holding it; the other {rest} also need the rename{hint}:")
}
