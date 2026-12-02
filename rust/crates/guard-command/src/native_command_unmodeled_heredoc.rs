//! The one heredoc a command's first line opens.
//!
//! A heredoc puts literal bytes on standard input. What matters to a review is
//! where that body ends, because everything under the delimiter is data while
//! everything beside it on the line is still command text. A delimiter read
//! wrong moves that boundary, and whatever lands on the wrong side of it is
//! either hidden from the review or kept from reaching one.

/// The one heredoc a first line opens: what runs before it, what follows its
/// delimiter on the same line, the delimiter itself and the body under it.
/// A second `<<` on that line opens a heredoc this reading does not hold.
pub(super) struct FirstHeredoc<'a> {
    pub(super) before: &'a str,
    pub(super) trailing: &'a str,
    pub(super) delimiter: &'a str,
    pub(super) quoted: bool,
    pub(super) body: &'a str,
}

pub(super) fn first_heredoc(text: &str) -> Option<FirstHeredoc<'_>> {
    let (line, body) = text.split_once('\n')?;
    let (before, after) = line.split_once("<<")?;
    let after = after.strip_prefix('-').unwrap_or(after).trim_start();
    let (delimiter, quoted, trailing) = delimiter_word(after)?;
    (!trailing.contains("<<")).then_some(FirstHeredoc {
        before,
        trailing,
        delimiter,
        quoted,
        body,
    })
}

/// The delimiter a `<<` names, read the way the shell reads it: one word,
/// ending where the word ends.
///
/// Two spellings say plainly what the delimiter is. An unquoted run of
/// ordinary characters is its own text, and a word inside one pair of quotes
/// is the text between them. Every other spelling — a word quoted in parts, a
/// backslash, a quote the line never closes, anything glued to the closing
/// quote — names a delimiter whose text differs from what the line shows, and
/// that difference moves the end of the body. The shell ends `<<'EOF'x` at
/// `EOFx`, so reading it as `EOF` would hand the review a body that still
/// holds the commands the shell is about to run.
fn delimiter_word(after: &str) -> Option<(&str, bool, &str)> {
    if let Some(quote) = after.chars().next().filter(|c| matches!(c, '\'' | '"')) {
        let inside = &after[quote.len_utf8()..];
        let end = inside.find(quote)?;
        let trailing = &inside[end + quote.len_utf8()..];
        return ends_the_word(trailing).then_some((&inside[..end], true, trailing));
    }
    let end = after
        .find(|current: char| !plain_delimiter_char(current))
        .unwrap_or(after.len());
    let (delimiter, trailing) = after.split_at(end);
    (!delimiter.is_empty() && ends_the_word(trailing)).then_some((delimiter, false, trailing))
}

/// Whether the word ends here: at the end of the line, at whitespace, or at an
/// operator that starts the next piece of the command.
fn ends_the_word(trailing: &str) -> bool {
    trailing.chars().next().is_none_or(|current| {
        current.is_whitespace() || matches!(current, ';' | '|' | '&' | '<' | '>' | '(' | ')')
    })
}

/// The characters an unquoted delimiter may be written with. Quote removal
/// leaves such a word exactly as written, so the characters on the line are
/// the delimiter. A quote, a backslash or an expansion makes it something
/// else, so none of them belongs here.
fn plain_delimiter_char(current: char) -> bool {
    current.is_ascii_alphanumeric()
        || matches!(current, '_' | '-' | '.' | '+' | ':' | '@' | '%' | ',' | '/')
}

/// One heredoc on the first line whose body cannot run commands: its
/// delimiter is quoted, or the body expands nothing. The heredoc need not end
/// the line. What follows the delimiter is the rest of the command, so it
/// answers for its own data movement the way the text around it does.
/// Reading the delimiter as everything left on the line left
/// `sort <<'EOF' > out.txt` unparseable here, and an unparseable shape has no
/// floor to reach, which blocks it outright with no approval left to give it.
pub(super) fn input_heredoc(text: &str) -> bool {
    let Some(heredoc) = first_heredoc(text) else {
        return false;
    };
    if !super::plain_after_heredocs(&format!("{}{}", heredoc.before, heredoc.trailing)) {
        return false;
    }
    let mut lines: Vec<&str> = heredoc.body.lines().collect();
    if lines.pop().map(str::trim) != Some(heredoc.delimiter)
        || lines.iter().any(|body| body.trim() == heredoc.delimiter)
    {
        return false;
    }
    heredoc.quoted || lines.iter().all(|body| !body.contains(['$', '`', '\\']))
}

/// The substitution read of a command whose heredocs only feed data, taken
/// over the text with those heredocs removed.
///
/// `cat > notes.txt <<'EOF' … EOF` followed by `git log -1 $(git rev-parse
/// HEAD)` reviews as either half on its own, yet together they blocked
/// outright with no approval left to give: the substitution reader refuses
/// any `<<`, and the redirect reader refuses any `$(`. `data_heredocs` proves
/// each body is data handed to `cat`, or a Python program spelled in the
/// text, and leaves the shell text around them; the substitution read then
/// runs over that text exactly as it does over a command with no heredoc, so
/// the programs a substitution runs and the place its output lands are judged
/// the same way.
///
/// A heredoc opened inside a substitution or a process substitution feeds
/// whatever runs there rather than the command around it, so a line that
/// opens one after `$(`, a backtick, `<(` or `>(` keeps the refusal.
pub(super) fn substitutions_after_data_heredocs(
    text: &str,
) -> Option<super::substitution::BoundedSubstitutions> {
    if !text.contains("<<") {
        return None;
    }
    let nested = text.lines().any(|line| {
        line.split_once("<<").is_some_and(|(before, _)| {
            before.contains("$(")
                || before.contains(['`'])
                || before.contains("<(")
                || before.contains(">(")
        })
    });
    if nested {
        return None;
    }
    let (shell, _) = super::shapes::data_heredocs(text)?;
    if shell.contains("<<") {
        return None;
    }
    super::substitution::bounded_substitutions(&shell)
        .or_else(|| super::substitution::reviewable_substitutions(&shell))
}

/// The text with each `$(cat <<'EOF' … EOF)` read as the `$(cat)` it is.
///
/// `git commit -m "$(cat <<'EOF' … EOF)"` is how agents write a multi-line
/// commit message: `cat` prints the body and the output becomes one argument.
/// A quoted delimiter keeps the body from expanding, and an unquoted one
/// leaves a body with no `$`, backtick or backslash as written, so every line
/// under it is data on `cat`'s standard input and runs nothing. Dropping the body
/// leaves the substitution this reader already bounds; without it the `<<`
/// alone sent the commit to an evaluation failure with no approval to give.
///
/// Only that exact shape folds: `cat` alone in the substitution, a delimiter
/// written plainly, nothing after it on the line, and the
/// substitution closing right under the delimiter line. The `$(` must be read
/// by the shell as a substitution, outside single quotes, an escape or a
/// comment, because a body the shell reads as command lines must never be
/// dropped. Text with no `<<` comes back unchanged, and any other heredoc
/// stays in place for the check that refuses it.
pub(super) fn fold_printed_heredocs(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("<<") {
        let (before, operator) = rest.split_at(start);
        let opened = before
            .trim_end()
            .strip_suffix("cat")
            .map(str::trim_end)
            .and_then(|head| head.strip_suffix("$("));
        let Some(head) = opened else {
            break;
        };
        if !reads_as_substitution(&format!("{out}{head}")) {
            break;
        }
        let after = &operator[2..];
        let (after, strip_tabs) = match after.strip_prefix('-') {
            Some(after) => (after, true),
            None => (after, false),
        };
        let after = after.trim_start_matches([' ', '\t']);
        let Some((delimiter, quoted, trailing)) = delimiter_word(after) else {
            break;
        };
        let Some((trailing, mut body)) = trailing.split_once('\n') else {
            break;
        };
        if !trailing.trim().is_empty()
            || !delimiter
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            break;
        }
        let closed = loop {
            let (line, next) = match body.split_once('\n') {
                Some((line, next)) => (line, Some(next)),
                None => (body, None),
            };
            let line = if strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line
            };
            if line == delimiter {
                break next;
            }
            // An unquoted delimiter lets the body expand, so it folds only
            // when the body holds nothing that could.
            if !quoted && line.contains(['$', '`', '\\']) {
                break None;
            }
            match next {
                Some(next) => body = next,
                None => break None,
            }
        };
        let Some(remaining) = closed.filter(|remaining| remaining.trim_start().starts_with(')'))
        else {
            break;
        };
        out.push_str(before);
        rest = remaining.trim_start();
    }
    out.push_str(rest);
    out
}

/// Whether a `$(` written after this text opens a substitution: no single
/// quote is open, no backslash escapes it, and no comment has started. An
/// ANSI-C `$'…'` string ends at a different quote than a plain one (`\'`
/// does not close it), so any `$'` outside double quotes refuses.
fn reads_as_substitution(prefix: &str) -> bool {
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut previous = ' ';
    for character in prefix.chars() {
        if single {
            single = character != '\'';
        } else if escaped {
            escaped = false;
        } else {
            match character {
                '\\' => escaped = true,
                '\'' if !double && previous == '$' => return false,
                '\'' if !double => single = true,
                '"' => double = !double,
                '#' if !double
                    && (previous.is_whitespace() || matches!(previous, ';' | '&' | '|' | '(')) =>
                {
                    return false;
                }
                _ => {}
            }
        }
        previous = character;
    }
    !single && !escaped
}

#[cfg(test)]
#[path = "native_command_unmodeled_heredoc_tests.rs"]
mod tests;
