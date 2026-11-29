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
//! unterminated quote, an unbalanced substitution, or an ANSI-C word whose
//! spelling holds a quote or a control character.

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
    if text.contains("<<") || text.contains("$\"") || has_case_word(text) {
        return None;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    // The contexts the reader is nested in; the last is the current one.
    let mut stack = vec![Context::Shell(0)];
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        let context = *stack.last()?;
        match character {
            '\\' => {
                out.push('\\');
                match chars.get(index + 1) {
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
                out.push('\'');
                out.push_str(&word.replace('`', "x"));
                out.push('\'');
                index = close + 1;
                continue;
            }
            '\'' if context != Context::Double => {
                let close = index + 1 + chars[index + 1..].iter().position(|c| *c == '\'')?;
                out.push('\'');
                out.extend(
                    chars[index + 1..close]
                        .iter()
                        .map(|c| if *c == '`' { 'x' } else { *c }),
                );
                out.push('\'');
                index = close + 1;
                continue;
            }
            '#' if context != Context::Double && starts_word(&chars, index) => return None,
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
    (stack.len() == 1 && stack[0] == Context::Shell(0)).then_some(out)
}

/// Whether the character at `index` begins a word, where a `#` starts a
/// comment.
fn starts_word(chars: &[char], index: usize) -> bool {
    index == 0
        || chars[index - 1].is_whitespace()
        || matches!(chars[index - 1], ';' | '&' | '|' | '(' | ')')
}

/// Whether `case` appears as a word, whose pattern `)` closes no
/// substitution.
fn has_case_word(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|word| word == "case" || word == "esac")
}

#[cfg(test)]
#[path = "native_command_unmodeled_quotes_tests.rs"]
mod tests;
