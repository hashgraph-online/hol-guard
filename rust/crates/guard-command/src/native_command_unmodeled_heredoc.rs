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
pub(super) fn ends_the_word(trailing: &str) -> bool {
    trailing.chars().next().is_none_or(|current| {
        current.is_whitespace() || matches!(current, ';' | '|' | '&' | '<' | '>' | '(' | ')')
    })
}

/// The characters an unquoted delimiter may be written with. Quote removal
/// leaves such a word exactly as written, so the characters on the line are
/// the delimiter. A quote, a backslash or an expansion makes it something
/// else, so none of them belongs here.
pub(super) fn plain_delimiter_char(current: char) -> bool {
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
/// whatever runs there rather than the command around it, so a heredoc
/// whose `<<` sits inside an open `$(`, backtick, `<(` or `>(`, on its own
/// line or one before it, keeps the refusal.
pub(super) fn substitutions_after_data_heredocs(
    text: &str,
) -> Option<super::substitution::BoundedSubstitutions> {
    if !text.contains("<<") || opens_a_heredoc_inside_a_substitution(text) {
        return None;
    }
    let (shell, _) = super::shapes::data_heredocs(text)?;
    if shell.contains("<<") {
        return None;
    }
    super::substitution::bounded_substitutions(&shell)
        .or_else(|| super::substitution::reviewable_substitutions(&shell))
}

/// Whether any heredoc's `<<` sits inside a substitution that is still open
/// there, counted across lines.
///
/// The scan follows the shell's own nesting: single quotes hide everything,
/// double quotes hide all but `$(`, backticks and escapes, and heredoc bodies
/// are skipped. A completed `$(…)` before the heredoc closes again and does
/// not count. Text the scan cannot follow, a `)` with nothing open or a
/// `case` whose patterns close with `)`, reads as nested so the refusal stays.
fn opens_a_heredoc_inside_a_substitution(text: &str) -> bool {
    let heredocs = crate::shell_structure::extract_heredocs(text);
    if heredocs.is_empty() {
        return true;
    }
    let chars: Vec<char> = text.chars().collect();
    // Each frame is one open construct: `true` for a substitution, `false`
    // for a plain group, with the double-quote state outside it.
    let mut frames: Vec<(bool, bool)> = Vec::new();
    let (mut single, mut double, mut word_start) = (false, false, true);
    let mut backtick = false;
    let mut index = 0;
    while index < chars.len() {
        if let Some(heredoc) = heredocs.iter().find(|h| h.body_start == index) {
            index = heredoc.end.max(index + 1);
            word_start = true;
            continue;
        }
        if heredocs.iter().any(|h| h.operator_start == index)
            && (backtick || frames.iter().any(|f| f.0))
        {
            return true;
        }
        let character = chars[index];
        let next = chars.get(index + 1).copied();
        let starts_word = word_start;
        word_start = false;
        if single {
            single = character != '\'';
            index += 1;
            continue;
        }
        match character {
            '\\' => index += 1,
            '\'' if !double => single = true,
            '"' => double = !double,
            '`' => backtick = !backtick,
            '$' if next == Some('(') => {
                frames.push((true, double));
                double = false;
                index += 1;
            }
            '$' if next == Some('{') => {
                let Some(close) = chars[index..].iter().position(|c| *c == '}') else {
                    return true;
                };
                index += close;
            }
            '<' | '>' if next == Some('(') && !double => {
                frames.push((true, double));
                index += 1;
            }
            '(' if !double => frames.push((false, double)),
            ')' if !double => {
                let Some((_, outer)) = frames.pop() else {
                    return true;
                };
                double = outer;
            }
            '#' if starts_word && !double => {
                index = chars[index..]
                    .iter()
                    .position(|c| *c == '\n')
                    .map_or(chars.len(), |at| index + at);
                continue;
            }
            _ if starts_word && !double && keyword_at(&chars, index, "case") => return true,
            _ => {}
        }
        word_start = !double && (character.is_whitespace() || ";&|()".contains(character));
        index += 1;
    }
    false
}

fn keyword_at(chars: &[char], index: usize, word: &str) -> bool {
    let length = word.chars().count();
    chars.len() >= index + length
        && chars[index..index + length]
            .iter()
            .copied()
            .eq(word.chars())
        && chars
            .get(index + length)
            .is_none_or(|c| c.is_whitespace() || ";&|()".contains(*c))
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

/// The command text with every heredoc taken out: each `<<DELIM` leaves its
/// line, and its body leaves the text up to and including the closing
/// delimiter. What is left is the command the shell runs, fed from somewhere
/// this text no longer shows.
///
/// `None` when the text opens no heredoc, or opens one this module cannot read
/// plainly: a here-string, a `<<` inside quotes or after a comment, a
/// delimiter spelled any way [`delimiter_word`] refuses, a second heredoc on
/// one line, a body that never closes, or a backslash on the marker's line or
/// outside single quotes before it, since an escape can move where the shell
/// ends the delimiter or the words around it.
///
/// Text holding whitespace other than a space, tab, carriage return or
/// newline is refused too. The shell splits words only on spaces and tabs,
/// so a character such as a no-break space stays inside a word or delimiter
/// where Rust's notion of whitespace would end it.
#[cfg(test)]
pub(super) fn without_heredoc_bodies(text: &str) -> Option<String> {
    heredocs_removed(text).map(|(shell, _)| shell)
}

/// The command text with every heredoc taken out, as described for
/// `without_heredoc_bodies`, plus whether every heredoc it removed wrote to
/// standard input: its `<<` names no descriptor, or descriptor 0 in any
/// spelling such as `00`. `cmd 3<<'EOF'` feeds descriptor 3 instead.
pub(super) fn heredocs_removed(text: &str) -> Option<(String, bool)> {
    if !text.contains("<<") || text.chars().any(unusual_whitespace) {
        return None;
    }
    let mut all_standard_input = true;
    let mut out = Vec::new();
    let mut lines = text.split('\n');
    while let Some(line) = lines.next() {
        let Some((before, after)) = line.split_once("<<") else {
            out.push(line.to_owned());
            continue;
        };
        if after.starts_with('<')
            || line.ends_with('\r')
            || line.contains('\\')
            || !plainly_unquoted(&format!("{}\n{before}", out.join("\n")))
        {
            return None;
        }
        let strip_tabs = after.starts_with('-');
        let after = after.strip_prefix('-').unwrap_or(after).trim_start();
        let (delimiter, _, trailing) = delimiter_word(after)?;
        if trailing.contains("<<") {
            return None;
        }
        loop {
            let next = lines.next()?;
            let candidate = if strip_tabs {
                next.trim_start_matches('\t')
            } else {
                next
            };
            if candidate == delimiter {
                break;
            }
        }
        let kept = without_descriptor(before);
        all_standard_input &= before[kept.len()..].bytes().all(|digit| digit == b'0')
            && !redirects_standard_input(trailing);
        out.push(format!("{}{trailing}", kept.trim_end()));
    }
    Some((out.join("\n"), all_standard_input))
}

/// Whether `tail`, the rest of a command line after a heredoc or here-string,
/// redirects standard input again. The shell applies redirects left to right,
/// so in `ssh web-1 <<'E' </dev/null` the heredoc is replaced and never read,
/// while in `ssh web-1 </dev/null <<'E'` the heredoc wins. A tail this cannot
/// read counts as a redirect, which leaves the command to the review floor.
pub(super) fn redirects_standard_input(tail: &str) -> bool {
    standard_input_redirects(tail).is_none_or(|spans| !spans.is_empty())
}

/// Byte spans of the unquoted redirects of standard input in `text`: a `<`,
/// `<>` or `<&` on descriptor 0, or an explicit `0>`, `0>>` or `0>&`, from
/// its descriptor digits through its target word. `None` when a target is not a plain word or a `<` cannot be
/// read. A `<(` process substitution is an argument, not a redirect.
pub(super) fn standard_input_redirects(text: &str) -> Option<Vec<(usize, usize)>> {
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut quote = None;
    let mut escaped = false;
    // Whether the next byte starts a shell word: true after an unquoted,
    // unescaped blank or operator, false after an escaped or quoted byte, so
    // `key\ #part` stays one word while `;#x` starts a comment.
    let mut word_start = true;
    let mut index = 0;
    while index < bytes.len() {
        let current = bytes[index];
        index += 1;
        let starts_word = word_start;
        if escaped {
            escaped = false;
            word_start = false;
            continue;
        }
        word_start = quote.is_none()
            && matches!(
                current,
                b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>'
            );
        match (quote, current) {
            (Some(open), _) if current == open => quote = None,
            (Some(b'"'), b'\\') => escaped = true,
            (Some(_), _) => {}
            (None, b'\\') => escaped = true,
            (None, b'\'' | b'"') => quote = Some(current),
            // A `#` that starts a word comments out the rest of the line, so
            // `ssh web-1 <<'E' # not </dev/null` still reads the heredoc.
            (None, b'#') if starts_word => {
                while bytes.get(index).is_some_and(|&byte| byte != b'\n') {
                    index += 1;
                }
            }
            (None, b'<' | b'>') => {
                let at = index - 1;
                match (current, bytes.get(index)) {
                    (b'<', Some(b'(')) => continue,
                    (b'<', Some(b'<')) => return None,
                    _ => {}
                }
                let digits = text[..at]
                    .bytes()
                    .rev()
                    .take_while(u8::is_ascii_digit)
                    .count();
                let word_start = at - digits;
                // Digits only name a descriptor when they are the whole word
                // before the operator; `a0<x` is the argument `a0` and fd 0.
                let names_descriptor = digits > 0
                    && (word_start == 0 || matches!(bytes[word_start - 1], b' ' | b'\t'));
                let zero = text[word_start..at].bytes().all(|digit| digit == b'0');
                // `<` with no descriptor reads descriptor 0; `>` with none
                // writes standard output, and only an explicit `0>`, as in
                // `0>&-`, takes descriptor 0 from the heredoc.
                // The `&` of `2>&1` or `|` of `>|` is part of the operator, not
                // a command separator.
                if matches!(bytes.get(index), Some(b'>' | b'&' | b'|')) {
                    index += 1;
                }
                if (names_descriptor && !zero) || (current == b'>' && !names_descriptor) {
                    continue;
                }
                while matches!(bytes.get(index), Some(b' ' | b'\t')) {
                    index += 1;
                }
                let target = index;
                while let Some(&byte) = bytes.get(index) {
                    match byte {
                        b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b'<' | b'>' | b'(' | b')' => {
                            break
                        }
                        b'\'' | b'"' | b'\\' | b'$' | b'`' => return None,
                        _ => index += 1,
                    }
                }
                if index == target {
                    return None;
                }
                spans.push((if names_descriptor { word_start } else { at }, index));
            }
            // A separator ends the simple command. Redirects after it, as in
            // `ssh web-1 <<'E'; cat </dev/null`, belong to the next command
            // and leave the heredoc on the remote login's standard input.
            (None, b';' | b'&' | b'|' | b'\n' | b'(' | b')') => break,
            _ => {}
        }
    }
    Some(spans)
}

/// `before` without the file descriptor a heredoc names right before its
/// `<<`, as in `git 0<<E push`. The shell reads a whole word of digits there
/// as part of the redirect, so it is not an argument of the command; digits
/// that end a longer word, as in `echo a0<<E`, stay an argument, and so do
/// digits that name the target of `>&`, `<&` or `>|`, as in `cmd 2>&1<<E`.
///
/// `before` never holds a backslash outside single quotes here, because
/// [`plainly_unquoted`] refuses one, so every character this reads is
/// unescaped.
pub(super) fn without_descriptor(before: &str) -> &str {
    let kept = before.trim_end_matches(|ch: char| ch.is_ascii_digit());
    if kept.len() == before.len() {
        return before;
    }
    let mut rest = kept.chars().rev();
    match (rest.next(), rest.next()) {
        (None, _) => kept,
        (Some(' ' | '\t' | '\n'), _) => kept,
        (Some(';' | '('), _) => kept,
        (Some('|' | '&'), before_it) if !matches!(before_it, Some('>' | '<')) => kept,
        _ => before,
    }
}

/// Whether `prefix` ends outside every quote and comment, read across all of
/// its lines; a comment ends at its newline. A heredoc marker there is a
/// redirect; anywhere else, such as inside a double quote opened on an
/// earlier line, it is literal text this reader leaves alone.
///
/// A backslash outside single quotes refuses the prefix. An escape can join
/// words, hide an operator or a comment, or continue a line, and each changes
/// what the marker means; text this reader refuses keeps its floor.
fn plainly_unquoted(prefix: &str) -> bool {
    let (mut single, mut double, mut comment) = (false, false, false);
    let mut previous = '\n';
    for character in prefix.chars() {
        if comment {
            comment = character != '\n';
        } else if single {
            single = character != '\'';
        } else {
            match character {
                '\\' => return false,
                '\'' if !double && previous == '$' => return false,
                '\'' if !double => single = true,
                '"' => double = !double,
                '#' if !double
                    && (previous.is_whitespace() || matches!(previous, ';' | '&' | '|' | '(')) =>
                {
                    comment = true;
                }
                _ => {}
            }
        }
        previous = character;
    }
    !single && !double && !comment
}

/// Whitespace to Rust that the shell keeps inside a word.
fn unusual_whitespace(character: char) -> bool {
    character.is_whitespace() && !matches!(character, ' ' | '\t' | '\n' | '\r')
}

#[cfg(test)]
#[path = "native_command_unmodeled_heredoc_tests.rs"]
mod tests;
