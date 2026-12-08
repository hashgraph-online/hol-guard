//! Quoted text read the way the shell reads it, through command substitutions.
//!
//! The unmodeled screen refuses every backtick it sees, since an unescaped one
//! runs a command. A backtick inside single quotes runs nothing, but the
//! shallow reader it relied on gave up on any text holding `$(`, because the
//! shell starts fresh quoting inside a substitution: in `"$(grep '`w' f)"` the
//! single quotes are live, although they sit inside double quotes. So
//! `test "$(grep -c '^| `w' README.md)" -eq 3`, a count of Markdown rows,
//! blocked outright with no approval left to give it, while the same `grep` on
//! its own ran.
//!
//! An ANSI-C word, `$'…'`, is single-quoted text with its escapes written out.
//! It runs nothing, and the parser already reads it as the word it spells, but
//! the screen refused it wherever it appeared. `test "$(git show HEAD:a)" =
//! $'a'` blocked while the same test against `'a'` ran.
//!
//! [`read_quotes`] answers with the text rewritten so the screen's own readers
//! see it plainly: every backtick the shell keeps as a character becomes `x`,
//! and every ANSI-C word becomes the single-quoted word it spells. Anything
//! this reader cannot follow exactly answers `None`, and the caller keeps its
//! older, stricter reading: a live backtick, a comment, a `case` (whose `)`
//! does not close a substitution), a heredoc, a locale string `$"…"`, an
//! unterminated quote, an unbalanced substitution, an ANSI-C word whose
//! spelling holds a quote or a control character, or a context that may read
//! quoted text as arithmetic: an arithmetic body holding a quote, `[[`, `$[`,
//! a parameter expansion, `let`, `declare` and the other builtins that take
//! `-i`, or a literal backtick in text that also holds a `[`, since an array
//! subscript expands it wherever it is later evaluated.

/// Where the reader is, outside any single-quoted span.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Context {
    /// Plain shell text, at the top or inside `$(`, with how many unmatched
    /// `(` it holds.
    Shell(usize),
    /// Inside double quotes.
    Double,
}

/// The text with each literal backtick read as `x` and each ANSI-C word as
/// the single-quoted word it spells, or `None` when the quoting cannot be
/// followed exactly.
pub(super) fn read_quotes(text: &str) -> Option<String> {
    read(text, false)
}

/// The same complete quote reader, allowing template literals only in the
/// literal source operand of a plain, top-level `node -e` launch. The caller
/// must independently prove that the interpreter launches name their sources.
/// A quoted shell value that can be evaluated again never gets this relief.
pub(super) fn read_inline_node_quotes(text: &str) -> Option<String> {
    if !text.contains('`') || text.contains('#') || text.contains("$'") {
        return None;
    }
    read(text, true)
}

fn read(text: &str, inline_node: bool) -> Option<String> {
    // A literal backtick beside a `[` may sit in an array subscript that a
    // later step evaluates: `$((x))` on a variable holding it, `test -v`,
    // `printf -v`, `read`, `unset` or a nested subscript all expand it.
    let subscript = text.contains('[');
    if text.contains("<<")
        || text.contains("$\"")
        || text.contains("$[")
        || text.contains("[[")
        || !inline_node && (text.contains("${") || subscript && text.contains('`'))
        || has_unfollowable_word(text)
    {
        return None;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    // The contexts the reader is nested in; the last is the current one.
    let mut stack = vec![Context::Shell(0)];
    let mut index = 0;
    let mut command_start = 0;
    // An ANSI-C word can spell `[` or a backtick with an escape such as
    // `\x5b`, which the checks on the raw text above cannot see.
    let (mut bracket, mut backtick) = (subscript, text.contains('`'));
    while index < chars.len() {
        let character = chars[index];
        let context = *stack.last()?;
        let top_level = stack.len() == 1 && context == Context::Shell(0);
        match character {
            '\\' => {
                out.push('\\');
                match chars.get(index + 1) {
                    Some('`') if inline_node => return None,
                    Some('`') => out.push('x'),
                    Some(&next) => out.push(next),
                    None => {}
                }
                index += 2;
                continue;
            }
            '`' => return None,
            '"' => {
                if context == Context::Double {
                    stack.pop();
                } else {
                    stack.push(Context::Double);
                }
                out.push('"');
            }
            '$' if inline_node && chars.get(index + 1) == Some(&'{') => return None,
            '$' if chars.get(index + 1) == Some(&'(') && chars.get(index + 2) == Some(&'(') => {
                if inline_node {
                    return None;
                }
                out.push('$');
                index = copy_arithmetic(&chars, index + 1, &mut out)?;
                continue;
            }
            '(' if chars.get(index + 1) == Some(&'(')
                && context != Context::Double
                && starts_word(&chars, index) =>
            {
                if inline_node {
                    return None;
                }
                index = copy_arithmetic(&chars, index, &mut out)?;
                continue;
            }
            '$' if chars.get(index + 1) == Some(&'(') => {
                stack.push(Context::Shell(0));
                out.push_str("$(");
                index += 2;
                continue;
            }
            '$' if chars.get(index + 1) == Some(&'\'') && context != Context::Double => {
                let (word, close) = crate::parser_segments::ansi_c_word(&chars, index)?;
                if word.contains('\'') || word.chars().any(char::is_control) {
                    return None;
                }
                bracket |= word.contains('[');
                backtick |= word.contains('`');
                if bracket && backtick {
                    return None;
                }
                out.push('\'');
                out.push_str(&word.replace('`', "x"));
                out.push('\'');
                index = close + 1;
                continue;
            }
            '\'' if context != Context::Double => {
                let close = index + 1 + chars[index + 1..].iter().position(|c| *c == '\'')?;
                if inline_node
                    && chars[index + 1..close].contains(&'`')
                    && (!top_level || !inline_node_operand(&chars, command_start, index, close))
                {
                    return None;
                }
                out.push('\'');
                out.extend(
                    chars[index + 1..close]
                        .iter()
                        .map(|c| {
                            if *c == '`' {
                                if inline_node { ' ' } else { 'x' }
                            } else {
                                *c
                            }
                        }),
                );
                out.push('\'');
                index = close + 1;
                continue;
            }
            '#' if context != Context::Double && starts_word(&chars, index) => return None,
            ';' | '&' | '|' | '\n' if top_level => {
                command_start = index + 1;
                out.push(character);
            }
            '(' => {
                if let Context::Shell(depth) = context {
                    *stack.last_mut()? = Context::Shell(depth + 1);
                }
                out.push('(');
            }
            ')' => {
                match context {
                    Context::Shell(0) if stack.len() > 1 => {
                        stack.pop();
                    }
                    Context::Shell(0) => return None,
                    Context::Shell(depth) => *stack.last_mut()? = Context::Shell(depth - 1),
                    Context::Double => {}
                }
                out.push(')');
            }
            other => out.push(other),
        }
        index += 1;
    }
    (stack.len() == 1 && stack[0] == Context::Shell(0) && (inline_node || !(bracket && backtick)))
        .then_some(out)
}

/// The single-quoted source must be the entire operand of a direct launch,
/// not a shell assignment, a command position, or a joined word. The prefix
/// starts after a separator the complete quote reader saw at the top level.
fn inline_node_operand(chars: &[char], start: usize, open: usize, close: usize) -> bool {
    if !chars.get(open.wrapping_sub(1)).is_some_and(|c| c.is_whitespace())
        || !chars.get(close + 1).is_none_or(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|'))
    {
        return false;
    }
    let prefix: String = chars[start..open].iter().collect();
    let words: Vec<&str> = prefix.split_whitespace().collect();
    matches!(words.as_slice(), ["node", "-e" | "--eval"])
}

/// Whether text the reader declined may evaluate a quoted word as
/// arithmetic, where a backtick inside it still runs: `((`, a subscript,
/// `$[`, a parameter expansion, or a word such as `let` or `declare`.
pub(super) fn may_evaluate_quotes(text: &str) -> bool {
    text.contains("((") || text.contains('[') || text.contains("${") || has_unfollowable_word(text)
}

/// Whether the character at `index` begins a word, where a `#` starts a
/// comment.
fn starts_word(chars: &[char], index: usize) -> bool {
    index == 0
        || chars[index - 1].is_whitespace()
        || matches!(chars[index - 1], ';' | '&' | '|' | '(' | ')')
}

/// Copies an arithmetic expansion `$((…))` or command `((…))` that opens at
/// `open`, and answers the index after it. The shell expands an arithmetic
/// body as if it were double-quoted, so a `'` there protects nothing and a
/// backtick between two of them still runs: a body holding any quote,
/// backtick or backslash is not read.
fn copy_arithmetic(chars: &[char], open: usize, out: &mut String) -> Option<usize> {
    let mut depth = 0usize;
    for (offset, character) in chars[open..].iter().enumerate() {
        match character {
            '\'' | '"' | '`' | '\\' => return None,
            '(' => depth += 1,
            ')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    let close = open + offset;
                    if chars[close - 1] != ')' {
                        return None;
                    }
                    out.extend(&chars[open..=close]);
                    return Some(close + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// Whether a word appears that this reader cannot follow: `case`, whose
/// pattern `)` closes no substitution, or a builtin that may evaluate its
/// quoted arguments as arithmetic, where an array subscript's expansion runs.
fn has_unfollowable_word(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|word| {
            matches!(
                word,
                "case" | "esac" | "let" | "declare" | "typeset" | "local" | "export" | "readonly"
            )
        })
}

#[cfg(test)]
#[path = "native_command_unmodeled_quotes_tests.rs"]
mod tests;
