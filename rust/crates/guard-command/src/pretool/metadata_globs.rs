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

/// Whether `word` matches `pattern`, where `*` matches any run and `?` any
/// one byte. Only the latest `*` is ever retried, so the work is bounded by
/// the product of the two lengths however many stars the pattern holds.
fn wildcard(pattern: &[u8], word: &[u8]) -> bool {
    let (mut at, mut from) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while from < word.len() {
        match pattern.get(at) {
            Some(b'*') => {
                star = Some((at, from));
                at += 1;
            }
            Some(&byte) if byte == b'?' || byte == word[from] => {
                at += 1;
                from += 1;
            }
            _ => match star {
                Some((star_at, star_from)) => {
                    at = star_at + 1;
                    from = star_from + 1;
                    star = Some((star_at, star_from + 1));
                }
                None => return false,
            },
        }
    }
    pattern[at..].iter().all(|&byte| byte == b'*')
}

/// Every match is a name `ls -d` of the same pattern prints: a leaf pattern
/// in one directory, or directories reached through a wildcard component.
/// Both need a match now, since under `nullglob` an empty pattern vanishes
/// and `du` then sizes the working directory instead. A summary does not
/// take the wildcard-directory form below a hidden folder (see
/// [`metadata_glob_operand`]). A `~` spelling takes either form only when the
/// shell expands it to the home both proofs screen.
fn listed_glob(operand: &str, context: super::PathContext<'_>, sums: bool) -> bool {
    (!operand.starts_with('~') || context.shell_home_matches)
        && (listing_reads::matched_leaf_glob_operand(operand, context)
            || (!(sums && hidden_component(operand))
                && listing_reads::lists_like_its_present_matches(
                    operand,
                    &["-d".to_owned()],
                    context,
                )))
}

/// Whether a component of `operand` names a hidden entry, or could match one.
fn hidden_component(operand: &str) -> bool {
    operand
        .split('/')
        .any(|component| component.starts_with('.') && !matches!(component, "." | ".."))
}

#[cfg(test)]
mod tests {
    use super::wildcard;

    #[test]
    fn wildcard_matches_like_the_shell_for_one_component() {
        for (pattern, word, expected) in [
            ("*.log", "run.log", true),
            ("*.log", "run.LOG", false),
            ("run-?.log", "run-1.log", true),
            ("run-?.log", "run-12.log", false),
            ("*a*b", "xaxxb", true),
            ("*a*b", "xaxxbc", false),
            ("**", "", true),
            ("a*", "", false),
        ] {
            assert_eq!(
                wildcard(pattern.as_bytes(), word.as_bytes()),
                expected,
                "{pattern} {word}"
            );
        }
    }

    /// A recursive matcher retries every split of the word for each star,
    /// so forty stars against this near miss would not finish. The test
    /// returning at all is the bound; it carries no wall-clock check.
    #[test]
    fn many_stars_against_a_near_miss_stay_bounded() {
        let pattern = format!("{}B.txt", "*a".repeat(40));
        let word = format!("{}b.txt", "a".repeat(80));
        assert!(!wildcard(pattern.as_bytes(), word.as_bytes()));
    }
}
