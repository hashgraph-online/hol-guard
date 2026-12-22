//! A printed substitution outside double quotes: `echo $(git rev-parse HEAD)`
//! or `echo files: $(ls src | wc -l)`.
//!
//! The shell splits what the inner command prints into words, and `echo` or
//! `printf '%s'` prints each of them, so the words reach nothing the quoted
//! spelling keeps from them. Two things differ. The text around the value has
//! no quotes, so it must be plain. And a value that spells a pattern lists
//! file names, so an inner command that spells a quoted path pattern, as in
//! `echo $(printf '%s' '/srv/*')`, is refused.

use crate::shell_structure::ShellCommandSubstitution;

/// Whether the unquoted word that holds `substitution` is plain text around
/// substitutions, and the inner command spells no pattern for it to print.
pub(super) fn printed_words(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    substitution: &ShellCommandSubstitution,
) -> bool {
    // `$((1 + 2))` is arithmetic and runs no command of its own.
    !substitution.body.starts_with('(')
        && !spells_pattern(&substitution.body)
        && plain_until_break(chars, spans, (0..substitution.start).rev())
        && plain_until_break(chars, spans, substitution.end..chars.len())
}

/// Whether every character of the word met along `places` is plain. A slash
/// is left out: `echo /srv/$(cmd)` could complete a path pattern.
fn plain_until_break(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    places: impl Iterator<Item = usize>,
) -> bool {
    for at in places {
        if spans.iter().any(|span| span.start <= at && at < span.end) {
            continue;
        }
        let character = chars[at];
        if character.is_ascii_whitespace() || ";&|".contains(character) {
            // An escaped blank does not end the word.
            return at.checked_sub(1).is_none_or(|before| chars[before] != '\\');
        }
        if !character.is_ascii_alphanumeric() && !"_-+.,:=%@".contains(character) {
            return false;
        }
    }
    true
}

/// Whether `body` spells a quoted or escaped pattern character beside a path:
/// the inner shell leaves it as text, so the print's shell would expand it.
fn spells_pattern(body: &str) -> bool {
    let (mut single, mut double, mut escaped) = (false, false, false);
    let (mut pattern, mut path) = (false, false);
    for character in body.chars() {
        let literal = escaped || single || double;
        if !std::mem::take(&mut escaped) {
            match character {
                '\\' if !single => escaped = true,
                '\'' if !double => single = !single,
                '"' if !single => double = !double,
                _ => {}
            }
        }
        pattern |= literal && matches!(character, '*' | '?' | '[');
        path |= character == '/';
    }
    pattern && path
}

#[cfg(test)]
#[path = "chain_literals_display_bare_tests.rs"]
mod tests;
