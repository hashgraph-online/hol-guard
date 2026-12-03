//! Credential-named labels that map to prose rather than to a value.
//!
//! A Rust or Ruby arm such as `"npm registry credentials" => "Guard treats
//! .npmrc as sensitive because…"` puts `=>` after the credential word, and an
//! i18n table such as `"Reset your password": "Click the link we sent to reset
//! your password."` pairs a phrase with a sentence. Neither assigns a secret.

/// Whether `matched` reads `=>` as its value, and the value after the arrow
/// is not a credential.
///
/// The line is judged again with the arrow's right-hand side as the value, so
/// a literal on the right of the arrow is still flagged. An arrow with nothing
/// after it on its line keeps the match, since its value is wrapped onto the
/// next line. Every other `=>` on the line is blanked before the line is
/// judged again, so one arm costs one scan of its line however many arms
/// share it.
pub(crate) fn is_arrow_value(
    matched: &str,
    preceding: &str,
    rest_of_line: &str,
    flagged: impl Fn(&str) -> bool,
) -> bool {
    let Some(index) = matched.find([':', '=']) else {
        return false;
    };
    if !matched[index..].starts_with('=') || matched[index + 1..].trim() != ">" {
        return false;
    }
    if rest_of_line.trim().is_empty() || rest_of_line.len() > MAX_REJUDGED_LINE {
        return false;
    }
    let Some(line_start) = line_start_within(preceding, MAX_REJUDGED_LINE) else {
        return false;
    };
    let line = format!(
        "{}{} {}",
        without_arrows(&preceding[line_start..]),
        &matched[..=index],
        without_arrows(rest_of_line)
    );
    !flagged(&line)
}

/// The longest line side the arrow check rebuilds and judges again. Each arm
/// rescans its line, so an arm on a longer line keeps its own judgment and
/// one long crafted line cannot make the scan quadratic.
const MAX_REJUDGED_LINE: usize = 4096;

/// Where the last line of `text` starts, looking back at most `limit` bytes,
/// or `None` when that line is longer than `limit`.
fn line_start_within(text: &str, limit: usize) -> Option<usize> {
    let window = text.len().saturating_sub(limit);
    match text.as_bytes()[window..]
        .iter()
        .rposition(|byte| matches!(byte, b'\n' | b'\r'))
    {
        Some(found) => Some(window + found + 1),
        None if window == 0 => Some(0),
        None => None,
    }
}

/// `text` with each `=>` replaced by two spaces, keeping quotes and offsets.
fn without_arrows(text: &str) -> String {
    text.replace("=>", "  ")
}

/// Whether `matched` closes a quoted multi-word label and its value is a
/// quoted sentence about that credential, such as `credentials" => "Guard
/// treats .pypirc as sensitive because it may contain package credentials."`.
///
/// Only the last `MAX_REJUDGED_LINE` bytes before the match are walked: a
/// match further into one long line keeps its finding, so many matches on a
/// single crafted line cannot make the scan quadratic.
pub(crate) fn is_sentence_for_label(matched: &str, preceding: &str) -> bool {
    let Some(line_start) = line_start_within(preceding, MAX_REJUDGED_LINE) else {
        return false;
    };
    let line = &preceding[line_start..];
    if line.matches('"').count() % 2 == 0 {
        return false;
    }
    let label = line.rsplit('"').next().unwrap_or_default();
    if !label.trim_start().contains(' ') || label.trim().is_empty() {
        return false;
    }
    let Some(index) = matched.find([':', '=']) else {
        return false;
    };
    let key = matched[..index].trim_end();
    let Some(name) = key.strip_suffix('"') else {
        return false;
    };
    if name.contains(['"', '\'']) {
        return false;
    }
    let value = matched[index + 1..].trim();
    value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .is_some_and(is_credential_sentence)
}

/// A sentence of six or more plain words that starts with a capital, ends
/// with `.`, `!` or `?`, names a kind of credential as a whole word, and
/// explains or instructs (`because`, `may`, `please`, `you`, `we`). A
/// passphrase with digits or symbols does not qualify, nor does a plain
/// sentence that only states something.
fn is_credential_sentence(text: &str) -> bool {
    let words: Vec<String> = text
        .split_whitespace()
        .map(|word| {
            word.trim_end_matches([',', ';', ':', '.', '!', '?'])
                .to_ascii_lowercase()
        })
        .collect();
    words.len() >= 6
        && text.starts_with(|first: char| first.is_ascii_uppercase())
        && text.ends_with(['.', '!', '?'])
        && words.iter().all(|word| {
            word.chars()
                .all(|letter| letter.is_ascii_alphabetic() || matches!(letter, '-' | '.' | '\''))
        })
        && words.iter().any(|word| {
            let singular = word.strip_suffix('s').unwrap_or(word);
            CREDENTIAL_KINDS.contains(&singular)
        })
        && words
            .iter()
            .any(|word| EXPLAINING_WORDS.contains(&word.as_str()))
}

const CREDENTIAL_KINDS: [&str; 5] = ["credential", "key", "password", "secret", "token"];

const EXPLAINING_WORDS: [&str; 7] = ["because", "may", "might", "please", "we", "you", "your"];
