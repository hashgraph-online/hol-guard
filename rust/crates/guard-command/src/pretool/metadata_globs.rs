//! Glob operands of metadata lookups: `stat`, `file` and a `du` summary.
//!
//! Each of these programs reports on the names the shell hands it and never
//! walks below them, so a pattern is as safe as the list of names it expands
//! to. A name a content reader may open, such as each match of
//! `~/work/app/parts/*.tsx` or `~/work/ck-*/rust/notes.txt`, clears the read
//! proof `cat` of the same pattern takes; `file` reads no more of it than
//! `cat` does, and `stat` reads less. A directory matched through a wildcard
//! component, as in `du -sh ~/work/ck-*/rust/target`, takes the proof
//! `ls -d` of the same pattern takes, which screens every match and refuses
//! a link or a hidden directory along the way.

use super::{listing_reads, safe_reads, search};

/// Whether the glob `operand` names only entries a metadata lookup may report
/// on. `after_options` says the word follows `--`, where a match spelled like
/// an option is still a file name; before it, such a match keeps the review.
/// `follows_links` is set when the lookup dereferences each name it is handed
/// (`stat -L`, `du -H`), so a listing proof, which judges a matched link by
/// its own entry, no longer covers it; the read proofs resolve every match
/// and still apply.
pub(super) fn metadata_glob_operand(
    operand: &str,
    context: super::PathContext<'_>,
    after_options: bool,
    follows_links: bool,
) -> bool {
    operand.contains(['*', '?', '['])
        && (after_options || !search::glob_matches_option_word(operand, context))
        && (read_glob(operand, context)
            || search::safe_glob_operand(operand, context, false)
            || (!follows_links && listed_glob(operand, context)))
        && search::listable_spelling(operand, context, false, false)
}

/// Every match is a file `cat` of the same pattern may open. The shell
/// expands a leading `~` from its own HOME, so a home spelling needs that
/// HOME to be the one this proof reads.
fn read_glob(operand: &str, context: super::PathContext<'_>) -> bool {
    (!operand.starts_with('~') || context.shell_home_matches)
        && (safe_reads::glob_file_matches(operand, context).is_some()
            || safe_reads::directory_glob_file_matches(operand, context).is_some())
}

/// Every match is a name `ls -d` of the same pattern prints: a leaf pattern
/// in one directory, or directories reached through a wildcard component.
/// Both need a match now, since under `nullglob` an empty pattern vanishes
/// and `du` then sizes the working directory instead.
fn listed_glob(operand: &str, context: super::PathContext<'_>) -> bool {
    listing_reads::matched_leaf_glob_operand(operand, context)
        || ((!operand.starts_with('~') || context.shell_home_matches)
            && listing_reads::lists_like_its_matches(operand, &["-d".to_owned()], context))
}
