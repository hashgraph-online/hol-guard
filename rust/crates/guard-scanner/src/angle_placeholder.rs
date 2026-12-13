//! Angle-bracket placeholders whose description holds spaces.
//!
//! Setup guides and command help write the value a reader must supply in
//! angle brackets. A bracketed name without spaces is already a placeholder
//! (see `reference_value`). A description such as `<your password>` or
//! `<a locally generated value>` has spaces, and the credential rule stops its
//! value at the first one, so the match holds only `<your`. This module reads
//! the rest of the bracket from the line so the caller can judge the whole
//! placeholder and the text after it.
//!
//! The words must read as words: letters only, each word in one case or
//! capitalised, none as long as a generated key. A bracket holding digits,
//! a mixed-case run or a long run is left to the credential rule.

/// The longest placeholder body read.
const MAX_BODY: usize = 64;

/// Punctuation that may close the text around a placeholder.
const CLOSERS: [char; 8] = [',', ';', ')', ']', '}', '`', '"', '\''];

/// The longest single word, shorter than the 20-character key rule.
const MAX_WORD: usize = 19;

/// The whole placeholder and the line text after it, when `value` opens an
/// angle-bracket description that holds spaces and closes later on the line.
/// A quoted value must close its quote right after the bracket, whether the
/// rule read it whole or stopped at the first space. The returned value keeps
/// its quotes, so the caller reads it as it would `"<NAME>"`.
pub(crate) fn spaced<'r>(value: &str, rest_of_line: &'r str) -> Option<(String, &'r str)> {
    let quote = value
        .chars()
        .next()
        .filter(|first| matches!(first, '"' | '\''));
    let opened = value[quote.map_or(0, char::len_utf8)..].strip_prefix('<')?;
    if let Some(quote) = quote {
        // A quoted value is read to its closing quote, spaces included.
        if let Some(body) = opened
            .strip_suffix(quote)
            .and_then(|inner| inner.strip_suffix('>'))
        {
            return (descriptive(body) && ends_the_value(rest_of_line))
                .then(|| (value.to_owned(), past_full_stop(rest_of_line)));
        }
    }
    if opened.contains('>') || !rest_of_line.starts_with(' ') {
        return None;
    }
    let mut end = rest_of_line.len().min(MAX_BODY + 1);
    while !rest_of_line.is_char_boundary(end) {
        end -= 1;
    }
    let window = &rest_of_line[..end];
    let close = window.find('>')?;
    let body = format!("{opened}{}", &rest_of_line[..close]);
    if !descriptive(&body) {
        return None;
    }
    let after = &rest_of_line[close + 1..];
    let (whole, after) = match quote {
        Some(quote) => (
            format!("{quote}<{body}>{quote}"),
            after.strip_prefix(quote)?,
        ),
        None => (format!("<{body}>"), after),
    };
    ends_the_value(after).then(|| (whole, past_full_stop(after)))
}

/// The text the caller still reads after the placeholder. When a sentence's
/// full stop ends the value, the closing brackets and quotes before it open
/// nothing (`ends_the_value` checked that whitespace or the end of the line
/// follows the stop), so nothing is left to read: a closing `'` is not
/// attached text, and the next sentence is not part of the expression.
fn past_full_stop(after: &str) -> &str {
    if after.trim_start_matches(CLOSERS).starts_with('.') {
        ""
    } else {
        after
    }
}

/// Whether the text after the placeholder ends the value rather than joining
/// more characters to it. Closing punctuation such as `,` or `)` may follow,
/// but only whitespace, the end of the line or a sentence's full stop may
/// come after it, so `<your password>,Kq7v...` still joins a key. Only ASCII
/// whitespace ends a shell word, so a no-break space does not.
fn ends_the_value(after: &str) -> bool {
    let rest = after.trim_start_matches(CLOSERS);
    let mut chars = rest.chars();
    chars.next().is_none_or(|next| match next {
        '.' => {
            let tail = chars.as_str();
            // A quoted literal or `$` expansion after a dot may extend the
            // value. Do not let sentence detection discard it before the
            // caller scans.
            chars.next().is_none_or(|after| after.is_ascii_whitespace())
                && !tail.trim_start().starts_with(['"', '\'', '`', '$'])
        }
        _ => next.is_ascii_whitespace(),
    })
}

/// Whether `body` is a short run of plain words.
fn descriptive(body: &str) -> bool {
    body.len() <= MAX_BODY
        && body
            .bytes()
            .all(|byte| byte.is_ascii_alphabetic() || matches!(byte, b' ' | b'-' | b'_' | b'.'))
        && body
            .split([' ', '-', '_', '.'])
            .filter(|word| !word.is_empty())
            .all(|word| word.len() <= MAX_WORD && one_case(word))
}

/// Whether `word` is all lower case, all upper case, or capitalised.
fn one_case(word: &str) -> bool {
    let tail = &word[1..];
    word.bytes().all(|byte| byte.is_ascii_lowercase())
        || word.bytes().all(|byte| byte.is_ascii_uppercase())
        || (word.as_bytes()[0].is_ascii_uppercase()
            && tail.bytes().all(|byte| byte.is_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::spaced;

    #[test]
    fn full_stop_does_not_discard_a_quoted_continuation() {
        for suffix in [
            ". \"synthetic\"",
            ". 'synthetic'",
            ". `synthetic`",
            "). \t\"synthetic\"",
            ". $synthetic",
            ". $'synthetic'",
            "). ${synthetic}",
        ] {
            assert!(spaced("\"<your token>\"", suffix).is_none(), "{suffix}");
            let remainder = format!(" token>{suffix}");
            assert!(spaced("<your", &remainder).is_none(), "{suffix}");
        }
        for suffix in ["", ".", ". Then say \"Done\".", "). Then continue.", "]."] {
            assert!(spaced("\"<your token>\"", suffix).is_some(), "{suffix}");
        }
    }
}
