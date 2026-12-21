//! A literal here-string feeds the command it follows, the way a heredoc
//! that expands nothing does.

use super::heredoc::{ends_the_word, plain_delimiter_char};

/// One here-string whose word is literal, so what it feeds the command is the
/// text written here: `git status <<< x`, or `ssh web-1 'bash -s' <<<
/// 'uptime'`. It is the one-line spelling of a heredoc that expands nothing,
/// which this reader already lets reach the owners' floor (see
/// [`super::heredoc::input_heredoc`]). Without this the same input spelled
/// `<<<` reached an evaluation failure for every program an extension owns
/// and blocked outright, with no approval left to give it, while `cat <<< x`
/// reviewed.
///
/// A word that expands, a second heredoc, a `<<<` the text cannot place
/// outside its quotes, and text on more than one line all keep the refusal.
/// Only the command the here-string belongs to is read here, so a later line
/// would run programs nothing here bounded. What follows the word on the
/// same line is the rest of the command and answers for its own data
/// movement.
pub(super) fn input_here_string(text: &str) -> bool {
    here_string_span(text).is_some_and(|(at, end)| {
        super::plain_after_heredocs(&format!("{} {}", &text[..at], &text[end..]))
    })
}

/// The command with its literal here-string removed, for the rules that own
/// the program it feeds. None when [`input_here_string`] would refuse it.
pub(super) fn without_here_string(text: &str) -> Option<String> {
    let (at, end) = here_string_span(text)?;
    // The descriptor in `git 0<<< x push` belongs to the redirect, not to the
    // program's arguments. The descriptor reader assumes no escapes, so a
    // prefix holding a backslash is left to the floor.
    let before = &text[..at];
    if before.contains('\\') {
        return None;
    }
    let before = super::heredoc::without_descriptor(before);
    input_here_string(text).then(|| {
        format!("{} {}", before.trim_end(), text[end..].trim_start())
            .trim()
            .to_owned()
    })
}

/// Where the only literal here-string starts and where its word ends.
pub(super) fn here_string_span(text: &str) -> Option<(usize, usize)> {
    // Only the command the here-string belongs to is read, so a second line
    // is refused. Bash splits words only at blanks, so any other space, such
    // as U+00A0, is refused too rather than read as a word break.
    if text
        .chars()
        .any(|current| current.is_whitespace() && !matches!(current, ' ' | '\t'))
    {
        return None;
    }
    let at = unquoted_here_string(text)?;
    let rest = &text[at + 3..];
    let after = rest.trim_start_matches([' ', '\t']);
    let end = at + 3 + (rest.len() - after.len()) + literal_word_length(after)?;
    let trailing = &text[end..];
    (ends_the_word(trailing) && !trailing.contains("<<")).then_some((at, end))
}

/// Where the only `<<<` in `text` starts, when it sits outside every quote and
/// no heredoc opens before it.
fn unquoted_here_string(text: &str) -> Option<usize> {
    let mut quote = None;
    let mut escaped = false;
    for (index, current) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match (quote, current) {
            (None | Some('"'), '\\') => escaped = true,
            (None, '\'' | '"') => quote = Some(current),
            (Some(open), _) if current == open => quote = None,
            (None, '<') if text[index..].starts_with("<<<") => return Some(index),
            (None, '<') if text[index..].starts_with("<<") => return None,
            _ => {}
        }
    }
    None
}

/// The length of the literal word a here-string starts with: a single-quoted
/// word, a double-quoted one that expands nothing, or a bare word of plain
/// characters.
fn literal_word_length(after: &str) -> Option<usize> {
    let mut characters = after.chars();
    match characters.next()? {
        quote @ ('\'' | '"') => {
            let close = after[1..].find(quote)? + 1;
            let body = &after[1..close];
            let expands = quote == '"' && body.contains(['$', '`', '\\']);
            (!expands).then_some(close + 1)
        }
        _ => {
            let length = after
                .find(|current: char| !(plain_delimiter_char(current) || current == '='))
                .unwrap_or(after.len());
            (length > 0).then_some(length)
        }
    }
}
