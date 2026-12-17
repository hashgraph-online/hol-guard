//! The literal words a loop header may hold.

use super::MAX_WORD_BYTES;

/// Whether a `~` or `^` after `before` is the mark Git reads as a parent, as
/// in `HEAD~1`, `HEAD^` or `main^2~3`. The shell expands a `~` only where a
/// word, or a value after `=` or `:`, starts, so behind a letter, a digit or
/// another mark it is text.
pub(super) fn parent_mark(before: &str) -> bool {
    before.ends_with(|c: char| c.is_ascii_alphanumeric() || c == '~' || c == '^')
        && !before.starts_with(['~', '^'])
}

pub(super) fn safe_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_WORD_BYTES
        && if value.contains(['~', '^']) {
            // `HEAD~1` and `main^2` are revisions. `.env~ignore` is a zsh
            // exclusion under EXTENDED_GLOB, and the shell may read `.env`.
            git_parent(value)
        } else {
            value.chars().all(plain)
        }
}

fn plain(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(c, '_' | '.' | '/' | '@' | '%' | '+' | '=' | ':' | ',' | '-')
}

/// A revision and its parent marks: `HEAD~1`, `HEAD^`, `main^2~3`.
fn git_parent(value: &str) -> bool {
    let mut characters = value.chars();
    let Some(first) = characters.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    let mut marked = false;
    let mut base = true;
    for character in characters {
        if matches!(character, '~' | '^') {
            marked = true;
            base = false;
            continue;
        }
        if base {
            if !plain(character) {
                return false;
            }
        } else if !character.is_ascii_digit() {
            return false;
        }
    }
    marked
}

/// A quoted word whose text holds the field separators the quotes protect,
/// such as `for spec in "1 first" "2 second"`.
///
/// The word is written back where the expansion stood, and the body keeps its
/// own quotes around that place, so a quoted reference becomes the quoted word
/// and stays the one field the loop passed it. Every field has to be a literal
/// word of its own, so the text written out can hold no operator, expansion or
/// pattern the loop never ran.
pub(super) fn spaced_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_WORD_BYTES
        && value.contains([' ', '\t'])
        && value
            .split([' ', '\t'])
            .all(|field| field.is_empty() || safe_value(field))
}

#[cfg(test)]
mod tests {
    use super::super::unroll;

    #[test]
    fn a_revision_with_a_parent_mark_is_a_plain_word() {
        for (word, written) in [
            ("HEAD~1", "HEAD~1"),
            ("HEAD^", "HEAD^"),
            ("main^2~3", "main^2~3"),
            ("\"HEAD~2\"", "HEAD~2"),
        ] {
            let text = unroll(&format!("for c in HEAD {word}; do git show $c; done"));
            let text = text.unwrap_or_else(|| panic!("{word}"));
            assert!(text.contains(&format!("git show {written}")), "{text}");
        }
    }

    #[test]
    fn a_tilde_exclusion_keeps_the_loop() {
        assert_eq!(unroll("for f in .env~ignore; do cat \"$f\"; done"), None);
    }

    #[test]
    fn a_tilde_the_shell_may_expand_keeps_the_loop() {
        for word in [
            "~", "~root", "a=~", "a:~", "a=~/x", "^HEAD", "x/~", "\"~/x\"", "~1",
        ] {
            assert_eq!(
                unroll(&format!("for c in {word}; do cat $c; done")),
                None,
                "{word}"
            );
        }
    }
}
