//! Where the command a heredoc feeds begins, when the text before it on the
//! same line holds quoted words.
//!
//! `cd 'my dir' && python3 - <<'EOF'` feeds the heredoc to `python3`, exactly
//! as `cd my-dir && python3 - <<'EOF'` does. The heredoc reader refused any
//! quote before `<<`, because a quoted `;` or `&&` is not an operator and
//! splitting there would name the wrong program. The refusal reached an
//! evaluation failure, which blocks with no approval left to give, while the
//! unquoted spelling of the same command reached review.
//!
//! This scan follows plain single and double quotes so an operator inside one
//! is not read as a split. Quoting it does not follow keeps the refusal: an
//! ANSI-C or locale string, a substitution or backtick (whose own quotes nest
//! inside a double-quoted word), and a quote left open, including one opened
//! on an earlier line.

/// The byte offset in `before` just past the last operator the shell reads as
/// one, or 0 when none. `earlier` is the text already read on lines before
/// this one, used only to tell whether a quote is still open.
///
/// `None` when a quote is left open, when the command after the split holds a
/// quote of its own, or when the text holds quoting this scan does not follow.
pub(super) fn command_start(earlier: &str, before: &str) -> Option<usize> {
    let quoted = |text: &str| text.contains(['\'', '"']);
    if !quoted(earlier) && !quoted(before) {
        return Some(split_at(before));
    }
    for text in [earlier, before] {
        if text.contains('`') || text.contains("$(") || text.contains("$'") || text.contains("$\"")
        {
            return None;
        }
    }
    if open_quote(earlier) {
        return None;
    }
    let (mut quote, mut escaped, mut start) = (None, false, 0usize);
    let mut previous = None;
    for (at, character) in before.char_indices() {
        let word_start = previous.is_none_or(starts_word);
        previous = Some(character);
        if escaped {
            // An escaped space joins words, so a `#` after it is no comment.
            (escaped, previous) = (false, Some('\\'));
            continue;
        }
        match quote {
            Some(open) if character == open => quote = None,
            Some('"') if character == '\\' => escaped = true,
            Some(_) => {}
            None => match character {
                '\'' | '"' => quote = Some(character),
                '\\' => escaped = true,
                ';' | '&' | '|' | '(' => start = at + 1,
                // The `<<` would sit inside a comment the reader does not model.
                '#' if word_start => return None,
                _ => {}
            },
        }
    }
    if quote.is_some() || escaped || quoted(&before[start..]) {
        return None;
    }
    Some(start)
}

/// The split the reader made before quotes were followed, for text without
/// any.
fn split_at(before: &str) -> usize {
    before.rfind([';', '&', '|', '(']).map_or(0, |at| at + 1)
}

/// Whether `character` ends a word, so a `#` after it starts a comment.
fn starts_word(character: char) -> bool {
    character.is_whitespace() || ";&|()".contains(character)
}

/// Whether `text` ends inside a quote or after a lone backslash. A quote in a
/// comment, such as `# don't`, opens nothing.
fn open_quote(text: &str) -> bool {
    let (mut quote, mut escaped, mut comment) = (None, false, false);
    let mut previous = None;
    for character in text.chars() {
        let word_start = previous.is_none_or(starts_word);
        previous = Some(character);
        if comment {
            comment = character != '\n';
            continue;
        }
        if escaped {
            // An escaped space joins words, so a `#` after it is no comment.
            (escaped, previous) = (false, Some('\\'));
            continue;
        }
        match quote {
            Some(open) if character == open => quote = None,
            Some('"') if character == '\\' => escaped = true,
            Some(_) => {}
            None => match character {
                '\'' | '"' => quote = Some(character),
                '\\' => escaped = true,
                '#' if word_start => comment = true,
                _ => {}
            },
        }
    }
    quote.is_some() || escaped
}

#[cfg(test)]
mod tests {
    use super::command_start;

    #[test]
    fn a_quoted_word_before_the_command_is_followed() {
        for (before, command) in [
            ("cd 'my dir' && python3 - ", "python3 - "),
            ("cd \"src\"; python3 ", "python3 "),
            ("echo 'a;b' && cat ", "cat "),
            ("echo \"a \\\" && b\" | cat ", "cat "),
            ("cd src && python3 ", "python3 "),
            ("python3 ", "python3 "),
        ] {
            let start = command_start("", before).unwrap_or_else(|| panic!("{before}"));
            assert_eq!(before[start..].trim_start(), command, "{before}");
        }
    }

    #[test]
    fn a_quote_in_an_earlier_comment_opens_nothing() {
        for earlier in [
            "# don't change imports",
            "ls # it's fine\ncd src",
            "echo a#'b'",
        ] {
            assert_eq!(command_start(earlier, "python3 "), Some(0), "{earlier:?}");
        }
        // A `#` inside a word or a quote is not a comment.
        assert_eq!(command_start("echo a#'b", "python3 "), None);
        assert_eq!(command_start("echo '# a' 'b", "python3 "), None);
        // `<<` after a comment start on its own line is not read.
        assert_eq!(command_start("", "echo 'a' # python3 "), None);
    }

    #[test]
    fn quoting_it_does_not_follow_is_refused() {
        for (earlier, before) in [
            // A quote opened on an earlier line is still open here.
            ("echo 'a", "b'' && python3 "),
            ("", "echo 'a && python3 "),
            ("", "echo \"$(echo \")\")\" && python3 "),
            ("", "echo `printf \"'\"` && python3 "),
            ("", "echo $'it\\'s' && python3 "),
            ("", "echo $\"hi\" && python3 "),
            // A quote in the command itself names something the reader does
            // not model.
            ("", "cd src && python3 'a.py' "),
            ("", "cd 'src' && 'python3' "),
        ] {
            assert_eq!(
                command_start(earlier, before),
                None,
                "{earlier:?} {before:?}"
            );
        }
    }
}

/// Where the command a heredoc feeds begins, following substitutions as well
/// as quotes, for a command whose own words hold either.
///
/// `git -c user.name="$(git config user.name || echo dev)" commit -F - <<'EOF'`
/// quotes a substitution with a `||` of its own. That operator belongs to the
/// substitution, not to the line, so the split follows `$(…)` nesting, with
/// the quoting each level opens afresh. A backtick, an ANSI-C or locale
/// string, a `)` with nothing open, a quote or substitution left open, or a
/// comment keeps the refusal. `earlier` is read first so a quote or
/// substitution still open from an earlier line refuses too; a newline there
/// ends a command like `;` does.
///
/// The caller decides which program may take a heredoc this way: the split
/// only says where that program's words start.
pub(super) fn nested_command_start(earlier: &str, before: &str) -> Option<usize> {
    let joined = if earlier.is_empty() {
        before.to_owned()
    } else {
        format!("{earlier}\n{before}")
    };
    let offset = joined.len() - before.len();
    // One frame per open substitution, holding the double-quote state outside it.
    let mut frames: Vec<bool> = Vec::new();
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut start = 0usize;
    let mut previous: Option<char> = None;
    let mut chars = joined.char_indices().peekable();
    while let Some((at, character)) = chars.next() {
        let word_start = previous.is_none_or(starts_word);
        previous = Some(character);
        if escaped {
            escaped = false;
            previous = Some('\\');
            continue;
        }
        if single {
            single = character != '\'';
            continue;
        }
        let next = chars.peek().map(|(_, next)| *next);
        match character {
            '`' => return None,
            '\\' => escaped = true,
            '$' if matches!(next, Some('\'' | '"')) && !double => return None,
            '$' if next == Some('(') => {
                chars.next();
                if chars.peek().map(|(_, next)| *next) == Some('(') {
                    return None;
                }
                frames.push(double);
                double = false;
                previous = Some('(');
            }
            '"' => double = !double,
            _ if double => {}
            '\'' => single = true,
            ')' => double = frames.pop()?,
            '#' if word_start => return None,
            ';' | '&' | '|' | '(' | '\n' if frames.is_empty() => start = at + 1,
            _ => {}
        }
    }
    if single || double || escaped || !frames.is_empty() || start < offset {
        return None;
    }
    Some(start - offset)
}
