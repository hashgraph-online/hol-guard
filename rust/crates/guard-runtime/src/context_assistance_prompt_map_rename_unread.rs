//! The project files the walk counted holding a renamed name that the rename
//! list does not name. The list only covers the files read for the note, so
//! its title could say "the other 5 also need the rename" without saying
//! which five; an agent then renamed the files it was shown and left the rest
//! calling the old name. These files go by path alone, never with their text.
use super::super::{Asked, Blocks, File};

/// Unread files named by path, at most.
const MAX_UNREAD: usize = 12;

/// `found`, a rename's blocks for `word`, with a block naming the files the
/// walk counted holding `word` that neither `files` nor `kept` is. Unchanged
/// when the walk kept no paths for `word` or every file holding it was read.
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
    let (count, paths) = (
        asked.exact[at].1,
        asked.exact_in.get(at).map_or(&[][..], Vec::as_slice),
    );
    let read = |path: &str| files.iter().chain(kept).any(|file| file.path == path);
    let unread: Vec<String> = (paths.iter()).filter(|path| !read(path)).cloned().collect();
    if unread.is_empty() {
        return (blocks, rewrite);
    }
    let mut entries: Vec<String> = unread.iter().take(MAX_UNREAD).cloned().collect();
    // The walk keeps only the first paths, so more files may hold it.
    if unread.len() > MAX_UNREAD || count > paths.len() {
        entries.push("(and more files)".to_owned());
    }
    blocks.push((
        format!("The other project files holding `{word}`:"),
        entries,
    ));
    (blocks, rewrite)
}
