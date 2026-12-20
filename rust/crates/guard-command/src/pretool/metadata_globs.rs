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
/// and still apply. `sums` marks a `du` summary, which walks below each match
/// to add up its size and names an unreadable child in its error: a wildcard
/// directory there takes the listing proof only outside hidden folders, where
/// the literal summary needs no walk proof either, and the names-only glob
/// proof `du` took before stays its own. `stat` and `file` never take that
/// names-only proof, which admits a credential-named file the read proof
/// refuses.
pub(super) fn metadata_glob_operand(
    operand: &str,
    context: super::PathContext<'_>,
    after_options: bool,
    follows_links: bool,
    sums: bool,
) -> bool {
    operand.contains(['*', '?', '['])
        && (after_options || !search::glob_matches_option_word(operand, context))
        && (read_glob(operand, context)
            || (sums && search::safe_glob_operand(operand, context, false))
            || (!follows_links && listed_glob(operand, context, sums)))
        && search::listable_spelling(operand, context, false, false)
}

/// Every match is a file `cat` of the same pattern may open, and at least one
/// is a name the shell's default, case-sensitive match produces. The read
/// proof matches ignoring case, so on its own it would admit `src/*.TS` when
/// only `index.ts` exists; the shell then passes nothing (`nullglob`) and the
/// lookup reports on the working directory instead. The shell expands a
/// leading `~` from its own HOME, so a home spelling needs that HOME to be
/// the one this proof reads.
fn read_glob(operand: &str, context: super::PathContext<'_>) -> bool {
    (!operand.starts_with('~') || context.shell_home_matches)
        && safe_reads::glob_file_matches(operand, context)
            .or_else(|| safe_reads::directory_glob_file_matches(operand, context))
            .is_some_and(|words| words.iter().any(|word| shell_matches(operand, word)))
}

/// Whether the shell's default glob match of `pattern` produces `word`: the
/// two have the same components, each literal component is equal and each
/// wildcard component matches with `*` and `?` and exact case.
fn shell_matches(pattern: &str, word: &str) -> bool {
    let (patterns, words): (Vec<&str>, Vec<&str>) =
        (pattern.split('/').collect(), word.split('/').collect());
    patterns.len() == words.len()
        && patterns.iter().zip(&words).all(|(pattern, word)| {
            if pattern.contains(['*', '?']) {
                wildcard(pattern.as_bytes(), word.as_bytes())
            } else {
                pattern == word
            }
        })
}

fn wildcard(pattern: &[u8], word: &[u8]) -> bool {
    match pattern.split_first() {
        None => word.is_empty(),
        Some((b'*', rest)) => (0..=word.len()).any(|skip| wildcard(rest, &word[skip..])),
        Some((b'?', rest)) => !word.is_empty() && wildcard(rest, &word[1..]),
        Some((byte, rest)) => word.first() == Some(byte) && wildcard(rest, &word[1..]),
    }
}

/// Every match is a name `ls -d` of the same pattern prints: a leaf pattern
/// in one directory, or directories reached through a wildcard component.
/// Both need a match now, since under `nullglob` an empty pattern vanishes
/// and `du` then sizes the working directory instead. A summary does not
/// take the wildcard-directory form below a hidden folder (see
/// [`metadata_glob_operand`]).
fn listed_glob(operand: &str, context: super::PathContext<'_>, sums: bool) -> bool {
    listing_reads::matched_leaf_glob_operand(operand, context)
        || ((!operand.starts_with('~') || context.shell_home_matches)
            && !(sums && hidden_component(operand))
            && listing_reads::lists_like_its_matches(operand, &["-d".to_owned()], context))
}

/// Whether a component of `operand` names a hidden entry, or could match one.
fn hidden_component(operand: &str) -> bool {
    operand
        .split('/')
        .any(|component| component.starts_with('.') && !matches!(component, "." | ".."))
}
