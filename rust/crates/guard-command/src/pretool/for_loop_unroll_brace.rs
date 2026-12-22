//! A loop word holding a comma brace, such as `src/{one,two}.ts`, written out
//! as the words bash and zsh make of it before the loop runs.

use super::super::brace_words::shell_brace_words;

/// The words `prefix` followed by the brace word at the start of `text` makes,
/// and how many bytes of `text` the word takes, or `None` when the word holds
/// anything but plain path characters, makes a single word (a brace the shell
/// leaves alone), would leave a brace in a word it makes, holds a brace
/// inside another or an empty alternative.
///
/// Only plain path characters are read, so a quote, `$`, backslash, backtick
/// or tilde inside the braced part keeps the loop as written. Glob characters
/// pass through: each word the braces make is then checked as the pattern it
/// is, as any other loop word is.
pub(in crate::pretool) fn list_words(prefix: &str, text: &str) -> Option<(Vec<String>, usize)> {
    let end = text.find([' ', '\t', ';', '\n']).unwrap_or(text.len());
    let raw = &text[..end];
    if !raw
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"{},._-/+@:%=*?[]".contains(&byte))
    {
        return None;
    }
    // An empty alternative, as in `{,x}`, is dropped by bash but kept as an
    // empty word by zsh, and a brace inside another is not followed.
    if unfollowed_brace(raw) {
        return None;
    }
    // The reader hands its words back last first.
    let mut words = shell_brace_words(&format!("{prefix}{raw}"))?;
    words.reverse();
    (words.len() > 1 && !words.iter().any(|word| word.contains(['{', '}']))).then_some((words, end))
}

/// Whether `text` holds a brace inside another, or an empty alternative
/// inside a brace. Commas outside every brace are literal text, so
/// `src/{one,two},,old.ts` is followed.
fn unfollowed_brace(text: &str) -> bool {
    let (mut depth, mut previous) = (0usize, None);
    for character in text.chars() {
        match character {
            '{' if depth > 0 => return true,
            '{' => depth += 1,
            ',' if depth > 0 && matches!(previous, Some('{' | ',')) => return true,
            '}' if depth > 0 && previous == Some(',') => return true,
            '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        previous = Some(character);
    }
    false
}
