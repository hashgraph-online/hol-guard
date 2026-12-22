//! Commands whose program is a variable the same text binds.
//!
//! Scripts often keep a whole remote login in a variable and run it by name:
//! `R="ssh -i key.pem web-1"` followed by `$R uptime`, or the array form
//! `R=(ssh web-1)` with `"${R[@]}" uptime`. The program word is an expansion,
//! so no rule matched it. Where the text itself binds the name to plain
//! words, they are written in its place, and the rules read that spelling as
//! extra evidence. It never replaces the text the decision is made on.

use std::collections::HashMap;

use super::nested::LEADING_WORDS;

/// `text` with each variable that stands where a program does replaced by the
/// words bound to it earlier, or `None` when there is none.
pub(super) fn with_bound_programs(text: &str) -> Option<String> {
    if !text.contains('$') || !text.contains('=') {
        return None;
    }
    // A comment binds nothing. When its extent is unclear the text is read as
    // it stands, which can only add a match.
    let code = super::functions::without_comments(text);
    let text = code.as_deref().unwrap_or(text);
    let mut bound: HashMap<String, String> = HashMap::new();
    let mut out = String::with_capacity(text.len());
    let mut replaced = false;
    let mut in_double = false;
    let mut at = 0;
    while at < text.len() {
        let rest = &text[at..];
        // Only a name, a `$` or the quote before one can start either form,
        // so a long run of spaces is not looked back over at every step.
        let opens =
            rest.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '_' | '$' | '"'));
        if opens && starts_a_command(&text[..at]) {
            if let Some((name, value, length)) = binding(rest) {
                match value {
                    Some(value) => bound.insert(name.to_owned(), value.to_owned()),
                    None => bound.remove(name),
                };
                out.push_str(&rest[..length]);
                at += length;
                continue;
            }
            if let Some((value, length)) = expansion(rest)
                .and_then(|(name, length)| bound.get(name).map(|value| (value, length)))
            {
                // A repeated long value is not written out without end.
                if out.len() + value.len() > crate::command_model::MAX_COMMAND_BYTES {
                    return None;
                }
                out.push_str(value);
                replaced = true;
                at += length;
                continue;
            }
        }
        let length = if in_double {
            None
        } else {
            quoted_data(rest, &text[..at])
        };
        if let Some(length) = length {
            out.push_str(&rest[..length]);
            at += length;
            continue;
        }
        let next = rest.chars().next()?;
        out.push(next);
        at += next.len_utf8();
        if next == '\\' {
            if let Some(escaped) = text[at..].chars().next() {
                out.push(escaped);
                at += escaped.len_utf8();
            }
        }
        in_double ^= next == '"';
    }
    replaced.then_some(out)
}

/// The length of the quoted string that starts `text` when it is only data.
/// A string that holds a substitution, or that the word before it runs as a
/// script, may bind and run a variable. A text with a heredoc is read
/// throughout, since an apostrophe in its body opens no string.
fn quoted_data(text: &str, before: &str) -> Option<usize> {
    let quote = text.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let runs = ["-c", "eval", "trap", "--"];
    let word = before.split_whitespace().next_back().unwrap_or_default();
    if runs.contains(&word) || before.contains("<<") || text.contains("<<") {
        return None;
    }
    let close = closing_quote(&text[1..], quote)?;
    let inside = &text[1..=close];
    (quote == '\'' || !(inside.contains("$(") || inside.contains('`'))).then_some(close + 2)
}

/// Where the string opened by `quote` just before `text` closes.
pub(super) fn closing_quote(text: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    text.char_indices().find_map(|(at, c)| {
        if escaped {
            escaped = false;
        } else if c == '\\' && quote == '"' {
            escaped = true;
        } else if c == quote {
            return Some(at);
        }
        None
    })
}

/// Whether a word written right after `before` is where a program is named.
fn starts_a_command(before: &str) -> bool {
    let line = before.trim_end_matches([' ', '\t']);
    if line.is_empty() || line.ends_with(['\n', ';', '&', '|', '(', '`']) {
        return !line.ends_with("\\\n");
    }
    line.len() < before.len()
        && LEADING_WORDS.contains(
            &line
                .rsplit(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '('))
                .next()
                .unwrap_or(line),
        )
}

/// A `NAME=value` that starts `text`: its name, the words it binds when they
/// are plain, and the length it takes.
fn binding(text: &str) -> Option<(&str, Option<&str>, usize)> {
    let (name, _) = text.split_once('=')?;
    if !is_name(name) {
        return None;
    }
    let start = name.len() + 1;
    let value = &text[start..];
    // The shell does not read quotes a plain value holds as quotes again, so
    // only an array's words may carry them.
    let array = value.starts_with('(');
    let (inner, length) = match value.chars().next() {
        Some(quote @ ('"' | '\'')) => {
            let close = value[1..].find(quote)? + 1;
            (&value[1..close], close + 1)
        }
        Some('(') => {
            let close = value.find(')')?;
            (&value[1..close], close + 1)
        }
        _ => {
            let end = value
                .find(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|'))
                .unwrap_or(value.len());
            (&value[..end], end)
        }
    };
    // More text joined to the value makes it something else, and an operator
    // inside it is a plain character to the shell, not one that splits.
    let ends = value[length..]
        .chars()
        .next()
        .is_none_or(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|' | ')'));
    let plain = ends
        && !inner.trim().is_empty()
        && (array || !inner.contains(['"', '\'']))
        && !inner.contains([';', '&', '|', '<', '>', '(', ')', '`', '\\', '\n', '#']);
    Some((name, plain.then_some(inner), start + length))
}

/// A `$NAME`, `${NAME}` or `"${NAME[@]}"` that starts `text` and is a word of
/// its own: the name and the length it takes.
fn expansion(text: &str) -> Option<(&str, usize)> {
    let (name, length) = if let Some(inside) = text.strip_prefix("\"${") {
        let name = &inside[..inside.find("[@]}\"")?];
        (name, 3 + name.len() + 5)
    } else if let Some(inside) = text.strip_prefix("${") {
        let name = &inside[..inside.find('}')?];
        (name, name.len() + 3)
    } else {
        let inside = text.strip_prefix('$')?;
        let end = inside
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(inside.len());
        (&inside[..end], end + 1)
    };
    let alone = text[length..]
        .chars()
        .next()
        .is_none_or(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|' | ')'));
    (is_name(name) && alone).then_some((name, length))
}

fn is_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}
