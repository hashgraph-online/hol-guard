//! The words a watch is read by: its keywords, its quoted names and the
//! names it copies values into.

use crate::pretool::generic::chain_literals::shell_variable::ordinary_shell_variable;

/// What follows the keyword `word` at the start of `text`, or `None` when
/// `text` starts with another word. A keyword on a line of its own leaves
/// nothing behind it.
pub(super) fn after_word<'a>(text: &'a str, word: &str) -> Option<&'a str> {
    let rest = text.strip_prefix(word)?;
    (rest.is_empty() || rest.starts_with([' ', '\t'])).then(|| rest.trim())
}

/// Whether a list that expands anything also spells `name` as a word of its
/// own. That takes in `${#name}`, `${!name}` and `$((name + 1))`, which read
/// the name without a `$` right in front of it.
pub(super) fn may_read(after: &[(String, &'static str)], name: &str) -> bool {
    after.iter().any(|(item, _)| item.contains('$'))
        && after.iter().any(|(item, _)| {
            item.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|word| word == name)
        })
}

/// Every name the body copies a value into, wherever the copy stands.
pub(super) fn copied_names(body: &[(String, &'static str)]) -> Vec<String> {
    let mut names = Vec::new();
    for (item, _) in body {
        // A group's steps share one item, spelled `{ a; b; }`. Only its
        // opening brace is cut off: `${s}` keeps its own.
        for piece in item.split(';') {
            let mut piece = piece.trim();
            while let Some(step) = ["then", "else", "{"]
                .into_iter()
                .find_map(|word| after_word(piece, word))
            {
                piece = step;
            }
            if let Some((name, _)) = copy(piece) {
                names.push(name.to_owned());
            }
        }
    }
    names
}

/// The two names of `p=$s` or `p="$s"`.
pub(super) fn copy(text: &str) -> Option<(&str, &str)> {
    let (name, value) = text.split_once('=')?;
    let source = quoted_name(value).or_else(|| value.strip_prefix('$').filter(|n| is_name(n)))?;
    (is_name(name) && ordinary_shell_variable(name)).then_some((name, source))
}

/// The name in a word that is exactly `"$name"` or `"${name}"`.
pub(super) fn quoted_name(word: &str) -> Option<&str> {
    let inner = word.strip_prefix("\"$")?.strip_suffix('"')?;
    let name = inner
        .strip_prefix('{')
        .map_or(Some(inner), |rest| rest.strip_suffix('}'))?;
    is_name(name).then_some(name)
}

pub(super) fn is_name(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic())
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A literal operand: a bare or quoted word no shell reads as anything else.
pub(super) fn plain_word(word: &str) -> bool {
    let inner = ['"', '\'']
        .into_iter()
        .find_map(|quote| word.strip_prefix(quote)?.strip_suffix(quote));
    let text = inner.unwrap_or(word);
    (inner.is_some() || !text.is_empty())
        && !text.starts_with('-')
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/' | '+'))
}

/// Whether a `sleep` is a pause: `sleep 0` is none.
pub(super) fn pauses(text: &str) -> bool {
    text.contains(|c| matches!(c, '1'..='9'))
}
