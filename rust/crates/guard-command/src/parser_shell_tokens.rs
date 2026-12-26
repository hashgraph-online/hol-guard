//! The shell's word splitting, read one character at a time.
//!
//! A word ends where the shell ends it: on unquoted whitespace. Quoting,
//! escapes, `$'…'`, `$$` and arithmetic are read here so the tokens hold the
//! text the shell would hand the command, not the spelling it was typed with.

use super::*;

/// How one word was spelled, for a reader that needs what the program receives.
#[derive(Default)]
struct WordSpelling {
    /// A quote or an escape wrote part of the word.
    literal: bool,
    /// Byte ranges an escaped line break left in the token.
    breaks: Vec<std::ops::Range<usize>>,
}

/// Each token of `command`, with the word the program receives for it. An escaped
/// line break is no part of a word, and a stream join such as `2>&1` that no quote
/// or escape spells is the shell's own, so the program receives nothing for it.
pub(crate) fn received_words(
    command: &str,
    preserve_backslash: bool,
) -> Result<Vec<(String, Option<String>)>, &'static str> {
    let mut spellings = Vec::new();
    let tokens = shell_tokens_mode(command, preserve_backslash, true, Some(&mut spellings))?;
    Ok(tokens
        .into_iter()
        .zip(spellings)
        .map(|(token, spelling)| {
            let mut word = token.clone();
            for range in spelling.breaks.into_iter().rev() {
                word.replace_range(range, "");
            }
            let shell_owned = !spelling.literal && (word.is_empty() || joins_streams(&word));
            (token, (!shell_owned).then_some(word))
        })
        .collect())
}

pub(crate) fn joins_streams(word: &str) -> bool {
    word.trim_start_matches(|value: char| value.is_ascii_digit())
        .strip_prefix(">&")
        .is_some_and(|stream| {
            !stream.is_empty() && stream.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(crate) fn shell_tokens(
    command: &str,
    preserve_backslash: bool,
) -> Result<Vec<String>, &'static str> {
    shell_tokens_mode(command, preserve_backslash, true, None)
}

pub(crate) fn shell_tokens_preserving_redirects(
    command: &str,
) -> Result<Vec<String>, &'static str> {
    shell_tokens_mode(command, false, false, None)
}

fn shell_tokens_mode(
    command: &str,
    preserve_backslash: bool,
    exclude_stderr_redirect: bool,
    mut spellings: Option<&mut Vec<WordSpelling>>,
) -> Result<Vec<String>, &'static str> {
    let mut tokens = Vec::new();
    let mut token = String::new();
    let mut token_started = false;
    let mut spelling = WordSpelling::default();
    let mut quote = Quote::None;
    let mut escaped = false;
    // Whether an unquoted backslash was kept literal (see `ansi_c::word`).
    let mut literal_backslash = false;

    let chars: Vec<char> = command.chars().collect();
    let mut characters = chars.iter().copied().enumerate();
    while let Some((index, current)) = characters.next() {
        if escaped {
            let start = token.len();
            if quote == Quote::Double && current != '"' && current != '\\' {
                token.push('\\');
            }
            token.push(current);
            if current == '\n' {
                spelling.breaks.push(start..token.len());
            } else {
                spelling.literal = true;
            }
            token_started = true;
            escaped = false;
            continue;
        }
        match quote {
            Quote::Single => {
                if current == '\'' {
                    quote = Quote::None;
                } else {
                    token.push(current);
                    token_started = true;
                }
            }
            Quote::Double => {
                if current == '"' {
                    quote = Quote::None;
                } else if current == '\\' {
                    escaped = true;
                    token_started = true;
                } else {
                    token.push(current);
                    token_started = true;
                }
            }
            Quote::None => match current {
                '1' | '2' | '&' | '>'
                    if exclude_stderr_redirect
                        && !token_started
                        && null_sink_redirect_end(&chars, index, preserve_backslash).is_some() =>
                {
                    // A shell redirection is not an argv operand. Preserve it
                    // in segment.text/spans, but exclude it from argument proofs.
                    let end = null_sink_redirect_end(&chars, index, preserve_backslash)
                        .unwrap_or(index + 1);
                    for _ in index + 1..end {
                        characters.next();
                    }
                }
                // `$(( … ))` hands the command a number, so the word holds
                // one rather than the arithmetic it was typed with. The word
                // that names the program is left alone: a number read into it
                // would name a program the shell never runs, and the command
                // has to stay as unreadable as it was typed.
                '$' if !tokens.is_empty()
                    && chars.get(index + 1) == Some(&'(')
                    && chars.get(index + 2) == Some(&'(') =>
                {
                    match super::arithmetic_close(&chars, index) {
                        Some(close) => {
                            token.push_str(super::ARITHMETIC_VALUE);
                            token_started = true;
                            for _ in index..close {
                                characters.next();
                            }
                        }
                        // A command substitution around a subshell. The
                        // segment parser refuses it, so the word only has to
                        // keep the spelling it was typed with.
                        None => {
                            token.push(current);
                            token_started = true;
                        }
                    }
                }
                '$' if chars.get(index + 1) == Some(&'$') => {
                    token.push_str("$$");
                    token_started = true;
                    characters.next();
                }
                '$' if chars.get(index + 1) == Some(&'\'') => {
                    let (literal, end) = super::ansi_c::word(&chars, index, literal_backslash)?;
                    token.push_str(&literal);
                    spelling.literal = true;
                    token_started = true;
                    for _ in index..end {
                        characters.next();
                    }
                }
                '\'' => {
                    quote = Quote::Single;
                    spelling.literal = true;
                    token_started = true;
                }
                '"' => {
                    quote = Quote::Double;
                    spelling.literal = true;
                    token_started = true;
                }
                '\\' if preserve_backslash => {
                    // An escaped quote is the quote character, and an escaped
                    // operator that ends the command is part of the word it
                    // ends, the way `find … -exec cat {} \;` ends its body.
                    if crate::command_tokens::windows_backslash_escapes(&chars, index) {
                        escaped = true;
                    } else {
                        literal_backslash = true;
                        token.push('\\');
                    }
                    token_started = true;
                }
                '\\' => {
                    escaped = true;
                    token_started = true;
                }
                value if is_shell_token_whitespace(value) => {
                    if token_started {
                        tokens.push(std::mem::take(&mut token));
                        let written = std::mem::take(&mut spelling);
                        if let Some(spellings) = spellings.as_deref_mut() {
                            spellings.push(written);
                        }
                        token_started = false;
                    }
                }
                value => {
                    token.push(value);
                    token_started = true;
                }
            },
        }
    }
    if quote != Quote::None || escaped {
        return Err("malformed_shell_quoting");
    }
    if token_started {
        tokens.push(token);
        if let Some(spellings) = spellings {
            spellings.push(spelling);
        }
    }
    Ok(tokens)
}
