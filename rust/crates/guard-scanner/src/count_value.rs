//! A count printed after a credential word, not a credential.
//!
//! Scripts that check files for credentials print what they found:
//! `lines naming a secret: 0`, `files with a token: 3`. The assignment rule
//! read the count as the value of `secret`, so an agent could not read the
//! result of its own harmless script.
//!
//! All of these must hold:
//!
//! - the value is an unquoted whole number on the same line, and nothing
//!   except a closing full stop follows it;
//! - it is `0`, or it has at most [`MAX_DIGITS`] digits and the words before
//!   the credential word say what is counted (`lines`, `matches`, `files`).
//!   `token: 12` alone stays flagged, and so does anything as long as a PIN;
//! - the separator is a colon. `PASSWORD=0` sets a value and stays flagged.

/// Most digits a labelled count may have. One fewer than the shortest PIN.
const MAX_DIGITS: usize = 3;

/// Longest label read before the credential word.
const MAX_LABEL: usize = 120;

/// Words that name the things a script counts.
const COUNTED: [&str; 14] = [
    "count",
    "entries",
    "files",
    "findings",
    "hits",
    "lines",
    "matches",
    "mentions",
    "names",
    "number",
    "occurrences",
    "programs",
    "rows",
    "total",
];

/// Whether the match reads a printed count as the credential's value.
/// `preceding` is the line before the match and `rest` the line after it.
pub(crate) fn is_count(matched: &str, preceding: &str, rest: &str) -> bool {
    if matched.contains(['\r', '\n', '=']) || !matches!(rest.trim_end(), "" | ".") {
        return false;
    }
    let Some((_, value)) = matched.split_once(':') else {
        return false;
    };
    let value = value.trim();
    let value = value.strip_suffix('.').unwrap_or(value);
    if value == "0" {
        return true;
    }
    !value.is_empty()
        && value.len() <= MAX_DIGITS
        && !value.starts_with('0')
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && names_counted_things(preceding)
}

/// Whether plain words, one of them a counted thing, lead to the match.
fn names_counted_things(preceding: &str) -> bool {
    preceding.len() <= MAX_LABEL
        && preceding
            .chars()
            .all(|letter| letter.is_ascii_alphabetic() || matches!(letter, ' ' | '\t' | '-'))
        && preceding
            .split_ascii_whitespace()
            .any(|word| COUNTED.iter().any(|name| word.eq_ignore_ascii_case(name)))
}

#[cfg(test)]
mod tests {
    use crate::scan_text;
    use guard_rules::MAX_SCAN_BYTES;

    fn flagged(text: &str) -> bool {
        scan_text(text, true, true, MAX_SCAN_BYTES, None)
            .matches
            .iter()
            .any(|matched| matched.classifier == "credential-assignment")
    }

    /// Joins the parts here, so this file holds no credential-shaped line.
    fn printed(label: &str, value: &str) -> String {
        format!("{label}{value}\n")
    }

    #[test]
    fn a_printed_count_is_not_a_credential() {
        for (label, value) in [
            ("lines naming a secret: ", "0"),
            ("lines naming a secret: ", "12"),
            ("files with a token: ", "3"),
            ("Total matches for password: ", "104"),
            ("lines naming a secret: ", "0."),
            ("secret: ", "0"),
        ] {
            let text = printed(label, value);
            assert!(!flagged(&text), "{text}");
        }
    }

    #[test]
    fn a_value_that_is_not_a_count_stays_flagged() {
        for (label, value) in [
            // No counted thing before the word.
            ("password: ", "123"),
            ("the token: ", "12"),
            // As long as a PIN, or written like one.
            ("lines naming a secret: ", "4829"),
            ("lines naming a secret: ", "482913"),
            ("lines naming a secret: ", "007"),
            // A value beside the count.
            ("lines naming a secret: ", "0 Kq7xP9mN2vR8"),
            ("lines naming a secret: ", "3, Kq7xP9mN2vR8"),
            ("lines naming a secret: ", "0Kq7xP9mN2vR8"),
            // Quoted, or set rather than printed.
            ("lines naming a secret: ", "'12'"),
            ("lines secret=", "482"),
            // A label holding more than plain words.
            ("lines=x password: ", "12"),
            ("lines naming a secret: ", "Kq7xP9mN2vR8"),
        ] {
            let text = printed(label, value);
            assert!(flagged(&text), "{text}");
        }
    }

    #[test]
    fn a_credential_below_the_count_stays_flagged() {
        let text = format!(
            "{}{}",
            printed("lines naming a secret: ", "0"),
            printed("password: ", "Kq7xP9mN2vR8")
        );
        assert!(flagged(&text));
    }
}
