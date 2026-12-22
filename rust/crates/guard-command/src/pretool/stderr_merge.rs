//! Trailing `2>&1` and `2>/dev/null` redirects inside a command segment.

/// Trailing `2>&1` redirects only join stderr to the segment's own stdout, so
/// the proof applies to the command without them. Every eligible redirect is
/// removed in one copy. The parser admits that redirect only at a token
/// boundary; a quoted or escaped `2>&1` operand is still the last argument but
/// leaves a quote or backslash in the text, so it stays.
fn stderr_merge_tail(segment: &crate::CommandSegmentV1) -> bool {
    segment.arguments.last().map(String::as_str) == Some("2>&1")
        && segment.tokens.last().map(String::as_str) == Some("2>&1")
}

pub(crate) fn without_stderr_merge(
    segment: &crate::CommandSegmentV1,
) -> Option<crate::CommandSegmentV1> {
    if !stderr_merge_tail(segment) {
        return None;
    }
    let mut merged = segment.clone();
    while stderr_merge_tail(&merged) {
        let Some(text) = merged.text.strip_suffix("2>&1") else {
            break;
        };
        let command = text.trim_end();
        if command.len() == text.len() || command.ends_with('\\') {
            break;
        }
        merged.arguments.pop();
        merged.tokens.pop();
        merged.text = command.to_owned();
    }
    Some(merged)
}

/// The one redirect `without_quiet_stderr` peels besides `2>&1`.
const STDERR_DISCARD: &str = "2>/dev/null";

/// The segment's last word is a trailing `2>&1` or `2>/dev/null`, written as
/// one unquoted token.
fn quiet_stderr_tail(segment: &crate::CommandSegmentV1) -> Option<&'static str> {
    ["2>&1", STDERR_DISCARD].into_iter().find(|redirect| {
        segment.arguments.last().map(String::as_str) == Some(*redirect)
            && segment.tokens.last().map(String::as_str) == Some(*redirect)
    })
}

/// The segment without its trailing `2>&1` and `2>/dev/null` redirects.
///
/// Both only decide where the command's own error text goes: joined to its
/// output, or discarded. Neither opens a file, so a proof that the command
/// itself writes nothing else holds without them. The redirect projection
/// already drops `>/dev/null` this way; `2>/dev/null` stays in the text so
/// read-only proofs can see it, and a write proof that refuses every `>`
/// would otherwise refuse `git add -A 2>/dev/null` while it admits
/// `git add -A >/dev/null`. A quoted or escaped copy leaves its quote or
/// backslash in the text and stays.
///
/// Parsers differ on whether a redirect stays among the words: one keeps it
/// as the last word, another (Windows) takes it out and leaves it only in the
/// text. The redirect is read from the text. It is taken off the words only
/// when every copy in the text is also a word, so a quoted operand with the
/// same spelling (`checkout -b new '2>/dev/null' 2>/dev/null`) is never
/// dropped in its place. Any other mix keeps the segment as it is.
pub(crate) fn without_quiet_stderr(
    segment: &crate::CommandSegmentV1,
) -> Option<crate::CommandSegmentV1> {
    let mut quiet = segment.clone();
    let mut peeled = false;
    while let Some(redirect) = ["2>&1", STDERR_DISCARD]
        .into_iter()
        .find(|redirect| quiet.text.ends_with(redirect))
    {
        let Some(text) = quiet.text.strip_suffix(redirect) else {
            break;
        };
        let command = text.trim_end();
        if command.len() == text.len() || command.ends_with('\\') {
            break;
        }
        let in_text = quiet.text.matches(redirect).count();
        let in_words = quiet
            .tokens
            .iter()
            .filter(|token| *token == redirect)
            .count();
        if quiet_stderr_tail(&quiet) == Some(redirect) {
            if in_words != in_text {
                return None;
            }
            quiet.arguments.pop();
            quiet.tokens.pop();
        } else if in_words + 1 != in_text {
            return None;
        }
        quiet.text = command.to_owned();
        peeled = true;
    }
    peeled.then_some(quiet)
}
