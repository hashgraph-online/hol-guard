//! An ANSI-C quoted word with no escape in it reads as the single-quoted word.
//!
//! Bash reads `$'Darwin'` exactly as `'Darwin'`: the `$'…'` form only differs
//! where its body holds a backslash escape. Readers that walk the raw text
//! refuse any `$'` outright, because an escape such as `$'\x64ocker'` can
//! spell a program name they would never see. That refusal also caught words
//! that hold no escape at all, so `[ "$(uname)" = $'Darwin' ] && echo mac` was
//! blocked with no approval left to give it, while the same test written with
//! `'Darwin'` was allowed.
//!
//! Only words whose body has no backslash are rewritten, and only where the
//! shell reads `$'` as ANSI-C quoting: outside single and double quotes, and
//! not after a backslash or as the second half of `$$`. Every other `$'`
//! stays in the text, so the refusals that read it still apply.

/// The text with each escape-free `$'body'` written as `'body'`.
pub(crate) fn with_plain_ansi_c(text: &str) -> String {
    let characters: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    while index < characters.len() {
        let character = characters[index];
        match character {
            '\\' => {
                out.push(character);
                if let Some(&next) = characters.get(index + 1) {
                    out.push(next);
                }
                index += 2;
            }
            '\'' => {
                let end = closing(&characters, index + 1, '\'');
                out.extend(&characters[index..end]);
                index = end;
            }
            '"' => {
                let end = closing_double(&characters, index + 1);
                out.extend(&characters[index..end]);
                index = end;
            }
            '$' if characters.get(index + 1) == Some(&'$') => {
                out.push_str("$$");
                index += 2;
            }
            '$' if characters.get(index + 1) == Some(&'\'') => {
                let end = closing(&characters, index + 2, '\'');
                let closed = characters.get(end - 1) == Some(&'\'') && end > index + 2;
                let body = &characters[index + 2..end.saturating_sub(1).max(index + 2)];
                if closed && !body.contains(&'\\') {
                    out.extend(&characters[index + 1..end]);
                } else {
                    out.extend(&characters[index..end]);
                }
                index = end;
            }
            _ => {
                out.push(character);
                index += 1;
            }
        }
    }
    out
}

/// Whether any `${…}` operand, read to the `}` that closes it past nested
/// `${…}` and through any `$(…)` inside it, holds a quote, a backslash or a
/// backtick.
fn brace_operand_quotes(characters: &[char]) -> bool {
    (0..characters.len()).any(|start| {
        if characters[start] != '$' || characters.get(start + 1) != Some(&'{') {
            return false;
        }
        let mut depth = 0usize;
        let mut parens = 0usize;
        let mut index = start + 1;
        while let Some(&character) = characters.get(index) {
            match character {
                '\'' | '"' | '\\' | '`' => return true,
                '(' if parens > 0 || characters[index - 1] == '$' => parens += 1,
                ')' if parens > 0 => parens -= 1,
                '{' if parens == 0 && characters[index - 1] == '$' => depth += 1,
                '}' if parens == 0 => {
                    depth -= 1;
                    if depth == 0 {
                        return false;
                    }
                }
                _ => {}
            }
            index += 1;
        }
        false
    })
}

/// Whether `text` holds a `$'` or `$"` the shell could read as an ANSI-C or
/// locale quote.
///
/// A `$` inside single quotes is a plain character, so `grep -c '^M$' f`
/// ends its pattern with an anchor and opens nothing: the quote after the
/// `$` closes the run. Readers that searched the raw text for `$'` took that
/// pattern for an ANSI-C word and refused the command outright, with no
/// approval left to give it.
///
/// The same holds for a `$` that ends a double-quoted run (`grep -c "end$"`).
/// A command substitution starts its own quoting, so a single quote inside
/// `"$(...)"` opens a run there. Every other `$'` and `$"` counts, inside
/// double quotes and after a backslash as well, so the refusals that read it
/// only lose the single-quoted ones. Text this scan cannot follow, a comment,
/// a heredoc, a `case` (whose `)` ends no substitution), a backtick, a `${…}`
/// whose operand quotes or escapes anywhere before its closing brace (it
/// starts quoting of its own, as in `"${x:-"it's"}"`, even after a nested
/// `${y}`) or quoting that never balances, is read as the raw text was.
pub(crate) fn opens_dollar_quote(text: &str) -> bool {
    let raw = text.contains("$'") || text.contains("$\"");
    if !raw {
        return false;
    }
    let characters: Vec<char> = text.chars().collect();
    let unreadable = text.contains(['#', '`'])
        || text.contains("<<")
        || brace_operand_quotes(&characters)
        || text
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|word| word == "case");
    if unreadable {
        return true;
    }
    let (mut single, mut double) = (false, false);
    // The double-quote state outside each open `(`.
    let mut outer: Vec<bool> = Vec::new();
    let mut index = 0;
    while index < characters.len() {
        let character = characters[index];
        if single {
            single = character != '\'';
            index += 1;
            continue;
        }
        let next = characters.get(index + 1).copied();
        match character {
            // `"x$"` ends with a plain `$`: the quote after it closes the run.
            '$' if double && next == Some('"') => {}
            '$' if matches!(next, Some('\'' | '"')) => return true,
            '\\' => {
                if next == Some('$') && matches!(characters.get(index + 2), Some('\'' | '"')) {
                    return true;
                }
                index += 2;
                continue;
            }
            '$' if next == Some('(') => {
                outer.push(double);
                double = false;
                index += 2;
                continue;
            }
            '(' if !double => outer.push(false),
            ')' if !double => match outer.pop() {
                Some(state) => double = state,
                None => return true,
            },
            '\'' if !double => single = true,
            '"' => double = !double,
            _ => {}
        }
        index += 1;
    }
    single || double || !outer.is_empty()
}

/// The index just past the `quote` that closes a run starting at `start`, or
/// the end of the text when it never closes.
fn closing(characters: &[char], start: usize, quote: char) -> usize {
    characters[start.min(characters.len())..]
        .iter()
        .position(|&character| character == quote)
        .map_or(characters.len(), |offset| start + offset + 1)
}

/// The index just past the `"` that closes a double-quoted run starting at
/// `start`, skipping backslash escapes.
fn closing_double(characters: &[char], start: usize) -> usize {
    let mut index = start;
    while index < characters.len() {
        match characters[index] {
            '\\' => index += 2,
            '"' => return index + 1,
            _ => index += 1,
        }
    }
    characters.len()
}

#[cfg(test)]
mod tests {
    use super::{opens_dollar_quote, with_plain_ansi_c};

    #[test]
    fn single_quoted_dollars_open_no_quote() {
        for text in [
            "wc -l $(grep -l 'x$' README.md)",
            "echo \"$(grep -c '^M$' README.md)\"",
            "echo \"n=$(awk '$2==\"x\"' f)\"",
            "grep -c 'end$' notes.txt && echo ok",
            "wc -l $(grep -l \"x$\" README.md)",
            "echo plain",
        ] {
            assert!(!opens_dollar_quote(text), "{text}");
        }
    }

    #[test]
    fn live_and_unreadable_dollar_quotes_still_count() {
        for text in [
            "$'\\x64ocker' ps",
            "echo $\"text\"",
            "echo \"$'a'\"",
            "echo \\$'a'",
            "echo $(printf $'a') 'x$'",
            "echo 'x$' $'a'",
            "echo 'x$' # it's $'a'",
            "case a in a) echo 'x$' $'b';; esac",
            "echo 'x$' ) $'b'",
            "echo 'x$ $'b'",
            "echo `printf 'x$'`",
        ] {
            assert!(opens_dollar_quote(text), "{text}");
        }
    }

    #[test]
    fn escape_free_words_lose_their_dollar() {
        for (written, plain) in [
            (
                "[ \"$(uname)\" = $'Darwin' ]",
                "[ \"$(uname)\" = 'Darwin' ]",
            ),
            ("echo $(pwd) $'a b'", "echo $(pwd) 'a b'"),
            ("x=$'v'; echo $'w'", "x='v'; echo 'w'"),
        ] {
            assert_eq!(with_plain_ansi_c(written), plain, "{written}");
        }
    }

    #[test]
    fn escapes_and_quoted_dollars_stay_as_written() {
        for written in [
            "$'\\x64ocker' ps",
            "echo $'a\\tb'",
            "echo \"$'a'\"",
            "echo '$'a''",
            "echo \\$'a'",
            "echo $$'a'",
            "echo $'unclosed",
        ] {
            assert_eq!(with_plain_ansi_c(written), written, "{written}");
        }
    }
}
