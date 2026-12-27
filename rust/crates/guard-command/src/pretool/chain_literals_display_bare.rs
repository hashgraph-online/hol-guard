//! A printed substitution outside double quotes: `echo $(git rev-parse HEAD)`
//! or `echo files: $(ls src | wc -l)`.
//!
//! The shell splits what the inner command prints into words, and `echo` or
//! `printf '%s'` prints each of them, so the words reach nothing the quoted
//! spelling keeps from them. Two things differ. The text around the value has
//! no quotes, so it must be plain. And a value that spells a pattern lists
//! file names, so an inner command that spells a quoted path pattern, as in
//! `echo $(printf '%s' '/srv/*')`, is refused.
//!
//! A pattern that a file holds is not known here. `echo $(cat list.txt)` can
//! show the names it matches, as `list=$(cat list.txt); echo $list` can, but
//! never what those files hold.

use crate::shell_structure::ShellCommandSubstitution;

/// Whether the unquoted word that holds `substitution` is plain text around
/// substitutions, and its inner commands spell no pattern between them, as
/// `$(printf /srv/)$(printf '*')` does.
pub(super) fn printed_words(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    substitution: &ShellCommandSubstitution,
) -> bool {
    // `$((1 + 2))` is arithmetic and runs no command of its own.
    if substitution.body.starts_with('(') {
        return false;
    }
    let before = plain_until_break(chars, spans, (0..substitution.start).rev(), 0);
    let after = plain_until_break(chars, spans, substitution.end..chars.len(), chars.len());
    let (Some(before), Some(after)) = (before, after) else {
        return false;
    };
    let bodies: Vec<&str> = spans
        .iter()
        .filter(|span| before <= span.start && span.end <= after)
        .map(|span| span.body.as_str())
        .collect();
    // Each body runs on its own, so only the text they print is joined.
    !bodies
        .iter()
        .any(|body| numbered_escape(body) || decodes(body))
        && !spells_pattern(&bodies)
}

/// Where the word met along `places` ends, `edge` when the text ends first,
/// or `None` when a character of it is not plain. A slash
/// is left out: `echo /srv/$(cmd)` could complete a path pattern.
fn plain_until_break(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    places: impl Iterator<Item = usize>,
    edge: usize,
) -> Option<usize> {
    for at in places {
        if spans.iter().any(|span| span.start <= at && at < span.end) {
            continue;
        }
        let character = chars[at];
        if character.is_ascii_whitespace() || ";&|".contains(character) {
            // An escaped blank does not end the word.
            let escaped = at
                .checked_sub(1)
                .is_some_and(|before| chars[before] == '\\');
            return (!escaped).then_some(at);
        }
        if !character.is_ascii_alphanumeric() && !"_-+.,:=%@".contains(character) {
            return None;
        }
    }
    Some(edge)
}

/// Whether `bodies` spell a quoted or escaped pattern character beside a path:
/// the inner shell leaves it as text, so the print's shell would expand it.
fn spells_pattern(bodies: &[&str]) -> bool {
    let (mut single, mut double, mut escaped) = (false, false, false);
    let (mut pattern, mut path) = (false, false);
    for character in bodies.iter().flat_map(|body| body.chars()) {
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

/// Whether `body` holds a backslash before `x`, `u`, `U` or two digits, which
/// `printf`, `echo` and `awk` print as the character with that number, so
/// `printf '\057srv\057\052'` spells a pattern without showing one. One
/// digit alone is a group of a `sed` script.
fn numbered_escape(body: &str) -> bool {
    body.as_bytes().windows(3).any(|three| {
        three[0] == b'\\'
            && (matches!(three[1], b'x' | b'u' | b'U')
                || (three[1].is_ascii_digit() && three[2].is_ascii_digit()))
    })
}

/// Whether `body` runs a program that turns encoded text into other text, or
/// prints a character by its number. `jq` and `yq` decode in their filters.
fn decodes(body: &str) -> bool {
    const DECODERS: &[&str] = &[
        "base32", "base32d", "base64", "base64d", "basenc", "implode", "openssl", "urid",
        "uudecode", "xxd",
    ];
    let spelled: String = body
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
        .collect();
    spelled
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .any(|word| DECODERS.contains(&word))
        || (spelled.contains("printf") && spelled.contains("%c"))
}

#[cfg(test)]
#[path = "chain_literals_display_bare_tests.rs"]
mod tests;
