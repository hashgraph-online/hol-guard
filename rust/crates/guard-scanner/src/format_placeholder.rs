//! Format strings that fill a credential in later.
//!
//! Source and tests build credential-shaped text with a format string, such
//! as Rust's `format!("Token: gho_{}", mask)` or Python's
//! `f"token={value}"`. The text holds only a short prefix and a placeholder;
//! the value comes from elsewhere when the string is built, so reading the
//! source shows no secret.

use crate::line_view::LineView;

/// The longest visible prefix before the placeholder.
const MAX_PREFIX: usize = 12;

/// The longest placeholder body, such as `0`, `token` or `:?`.
const MAX_SPEC: usize = 32;

/// The most line text read on either side of a match. A longer line keeps the
/// match, so each match costs bounded work however many share a line.
const MAX_WINDOW: usize = 512;

/// Whether a credential assignment's value is a short prefix followed by a
/// format placeholder inside a string literal, with no literal text joined
/// to it. The rule stops the value at a brace, so the placeholder's body may
/// sit in the match, in `rest_of_line`, or across both. An unquoted
/// `{user.password}` is an object or JSX expression, not a format string.
/// After the placeholder the string may only end, or go on past whitespace
/// or an escape such as `\n`; once it ends, the format arguments may not
/// join text with `+` or pass a literal of their own.
pub(crate) fn is_format_placeholder(matched: &str, line: &LineView<'_>) -> bool {
    let Some(index) = matched.find([':', '=']) else {
        return false;
    };
    let before = line.line_before();
    let rest_of_line = line.rest_of_line();
    if before.len() > MAX_WINDOW || rest_of_line.len() > MAX_WINDOW {
        return false;
    }
    let value = matched[index + 1..].trim_start();
    let delimiter = match value.chars().next() {
        Some(quote @ ('"' | '\'')) => Some(quote),
        _ => open_string(before.chars().chain(matched[..index].chars())),
    };
    let Some(delimiter) = delimiter else {
        return false;
    };
    let value = value.strip_prefix(['"', '\'']).unwrap_or(value);
    let Some((prefix, opened)) = value.split_once('{') else {
        return false;
    };
    let tail = format!("{opened}{rest_of_line}");
    let Some(close) = tail.find('}') else {
        return false;
    };
    let (spec, after) = (&tail[..close], &tail[close + 1..]);
    prefix.len() <= MAX_PREFIX
        && prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        && spec.len() <= MAX_SPEC
        && spec.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'?' | b'#')
        })
        && closes_cleanly(after, delimiter)
}

/// Whether the text after a placeholder's `}` leaves it standing alone: the
/// string ends there, or goes on after whitespace or an escape sequence, and
/// the arguments after the string join nothing to it and pass no literal.
fn closes_cleanly(after: &str, delimiter: char) -> bool {
    let separated = after.is_empty()
        || after.starts_with([delimiter, ' ', '\t'])
        || ["\\n", "\\r", "\\t"]
            .iter()
            .any(|escape| after.starts_with(escape));
    if !separated {
        return false;
    }
    match string_end(after, delimiter) {
        Some(end) => !after[end + 1..].contains(['"', '\'', '+']),
        None => !after.contains('+'),
    }
}

/// The byte offset of the first unescaped `delimiter` in `text`.
fn string_end(text: &str, delimiter: char) -> Option<usize> {
    let mut escaped = false;
    text.char_indices().find_map(|(at, character)| {
        if std::mem::take(&mut escaped) {
            return None;
        }
        escaped = character == '\\';
        (character == delimiter).then_some(at)
    })
}

/// The quote of the string literal still open at the end of `text`, if any.
/// A `"` inside single quotes is text, and so is a `'` inside double quotes.
/// A `'` after a word character or `&` or `<`, as in `can't` or a Rust
/// lifetime such as `&'a`, opens nothing, unless the word is a lone string
/// prefix such as Python's `f'` or `rb'`.
fn open_string(text: impl Iterator<Item = char>) -> Option<char> {
    let mut open: Option<char> = None;
    let (mut escaped, mut previous, mut word) = (false, ' ', String::new());
    for character in text {
        if std::mem::take(&mut escaped) {
            previous = character;
            word.clear();
            continue;
        }
        if character == '\\' {
            escaped = true;
        } else if open == Some(character) {
            open = None;
        } else if open.is_none()
            && (character == '"'
                || character == '\''
                    && (string_prefix(&word)
                        || !(previous.is_alphanumeric() || matches!(previous, '_' | '&' | '<'))))
        {
            open = Some(character);
        }
        if character.is_alphanumeric() || character == '_' {
            if word.len() < 3 {
                word.push(character);
            } else {
                word.push('_');
            }
        } else {
            word.clear();
        }
        previous = character;
    }
    open
}

/// Whether a word is a Python string prefix such as `f`, `rb` or `Fr`.
fn string_prefix(word: &str) -> bool {
    !word.is_empty()
        && word.len() <= 2
        && word
            .chars()
            .all(|character| matches!(character.to_ascii_lowercase(), 'f' | 'r' | 'b' | 'u'))
}

#[cfg(test)]
mod tests {
    use crate::scan_text;
    use guard_rules::MAX_SCAN_BYTES;

    fn flagged(text: &str, local_content: bool) -> bool {
        scan_text(text, local_content, true, MAX_SCAN_BYTES, None)
            .matches
            .iter()
            .any(|matched| matched.classifier == "credential-assignment")
    }

    #[test]
    fn a_format_string_that_fills_the_value_in_later_holds_no_secret() {
        for line in [
            "        let report = format!(\"  - Token: gho_{}\\n  - Scopes: repo\\n\", mask);\n",
            "    line = f\"token={value}\"\n",
            "    line = \"password: {0}\".format(secret)\n",
            "    println!(\"api_key = {:?}\", key);\n",
            "    let header = format!(\"token: ghp_{token}\");\n",
            "    line = f'token={value}'\n",
            "    msg = f\"can't send: token={value}\"\n",
        ] {
            assert!(!flagged(line, true), "{line}");
            assert!(!flagged(line, false), "{line}");
        }
    }

    #[test]
    fn a_placeholder_joined_to_literal_text_stays_flagged() {
        let tail = "Kq7vR2xT9m".repeat(2);
        for line in [
            format!("    line = f\"token={{value}}{tail}\"\n"),
            format!("    line = f\"token={tail}{{value}}\"\n"),
            format!("    line = \"token: gho_{{}}-{tail}\"\n"),
            format!("    line = \"token: gho_{{{{}}{tail}\"\n"),
            format!("    line = \"token: gho_{{\\\"x\\\"}}{tail}\"\n"),
            format!("    line = format!(\"password: {{}}.{tail}\", mask);\n"),
            format!("    line = format!(\"password: {{}}/{tail}\", mask);\n"),
            format!("    line = format!(\"password: {{}}:{tail}\", mask);\n"),
            format!("    line = \"password: {{0}}\".format(\"{tail}\")\n"),
        ] {
            assert!(flagged(&line, true), "{line}");
        }
    }

    #[test]
    fn a_placeholder_outside_a_string_or_before_a_join_stays_flagged() {
        for line in [
            "    password = {secret}\n",
            "    line = f\"token={value}\" + \"live-suffix\"\n",
            "    note = '\"'; password = {secret}\n",
            "    fn read<'a>(x: &'a str) { password = {secret} }\n",
        ] {
            assert!(flagged(line, true), "{line}");
        }
    }

    #[test]
    fn a_placeholder_on_a_long_line_stays_flagged() {
        let padding = " ".repeat(super::MAX_WINDOW + 1);
        let before = format!("    line = f\"{padding}token={{value}}\"\n");
        let after = format!("    line = f\"token={{value}}{padding}\"\n");
        assert!(flagged(&before, true));
        assert!(flagged(&after, true));
        assert!(!flagged("    line = f\"token={value}\"\n", true));
    }
}
