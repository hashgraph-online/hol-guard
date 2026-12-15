//! Quoting a lexed word back into shell text for the contained sink.

/// Whether a leading `NAME=value` word would need quotes to be given back.
/// The lexer drops quotes, so `CI='a b'` (an assignment) and `'CI=a b'` (a
/// command name) arrive as one word, and no quoting rebuilds both.
pub(in crate::pretool) fn quoted_leading_assignment<'a>(
    words: impl Iterator<Item = &'a str>,
) -> bool {
    words
        .take_while(|word| crate::parser_executables::assignment_name(word).is_some())
        .any(|word| shell_quote(word) != word)
}

/// A word as the shell would have to be given it back.
pub(super) fn shell_quote(value: &str) -> String {
    if value.is_empty() {
        return "''".to_owned();
    }
    if value
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || "_@%+=:,./-".contains(character))
    {
        return value.to_owned();
    }
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

pub(super) fn shlex_join<'a>(values: impl Iterator<Item = &'a str>) -> String {
    values.map(shell_quote).collect::<Vec<_>>().join(" ")
}
