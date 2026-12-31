//! A command written again without the quoting the harm rule's readers do not
//! follow: `$'…'`, `$"…"`, and quote marks in a comment or a heredoc body.
//!
//! Those readers look for a redirect or a lone `&` outside quotes. In
//! `echo $'\'' > notes.txt` a reader that pairs plain quotes takes the `>` as
//! quoted text and never sees the file it replaces. The rule therefore judges
//! such a command twice, as written and as it is spelled here, and keeps the
//! review when either reading does. A second reading can only add a review.

use crate::shell_structure::{extract_heredocs, ShellHeredoc};
use crate::CanonicalCommandV1;

/// Whether `judge` keeps the review of `text` once its `$'…'` and `$"…"` words
/// are spelled plainly. Quoting that cannot be spelled is left to the harm
/// rule, which keeps every such command.
pub(in crate::pretool::workspace_contained::entry) fn another_reading(
    text: &str,
    judge: impl Fn(&CanonicalCommandV1, &str) -> bool,
) -> bool {
    respelled(text)
        .is_some_and(|plain| super::parsed(&plain).is_none_or(|model| judge(&model, &plain)))
}

/// `text` spelled plainly, when it holds a `$'…'` or `$"…"` word.
pub(in crate::pretool::workspace_contained::entry) fn respelled(text: &str) -> Option<String> {
    if !text.contains("$'") && !text.contains("$\"") {
        return None;
    }
    // A quote mark in a body would be paired with one outside it.
    let masked = without_heredoc_bodies(text);
    let quotes = |text: &str| text.matches(['\'', '"', '\\']).count();
    plainly(if quotes(&masked) == quotes(text) {
        text
    } else {
        &masked
    })
}

/// The texts to judge for `text`: itself, then its plain spelling when that
/// differs. `None` when it holds such quoting and cannot be spelled plainly.
pub(super) fn readings(text: &str) -> Option<Vec<String>> {
    let mut found = vec![text.to_owned()];
    let heredocs = extract_heredocs(text);
    let masked = without_bodies(text, &heredocs);
    // A body without a quote mark misleads no reader.
    let bodies_quote =
        masked.matches(['\'', '"', '\\']).count() != text.matches(['\'', '"', '\\']).count();
    let source = if bodies_quote { &masked } else { text };
    match spelled(source) {
        Spelling::Plain if !bodies_quote => {}
        Spelling::Plain => found.push(masked),
        Spelling::Changed(plain) => found.push(plain),
        Spelling::Unknown => return None,
    }
    Some(found)
}

/// `text` with its `$'…'` and `$"…"` words spelled plainly, when it has any.
pub(super) fn plainly(text: &str) -> Option<String> {
    match spelled(text) {
        Spelling::Changed(plain) => Some(plain),
        Spelling::Plain | Spelling::Unknown => None,
    }
}

/// [`without_bodies`] for a text whose bodies are not at hand.
pub(super) fn without_heredoc_bodies(text: &str) -> String {
    without_bodies(text, &extract_heredocs(text))
}

/// `text` with each heredoc body blanked. The line that ends a body stays, so
/// what follows it is still read as commands.
fn without_bodies(text: &str, heredocs: &[ShellHeredoc]) -> String {
    let mut characters: Vec<char> = text.chars().collect();
    for heredoc in heredocs {
        for character in &mut characters[heredoc.body_start..heredoc.body_end] {
            if *character != '\n' {
                *character = ' ';
            }
        }
    }
    characters.into_iter().collect()
}

enum Spelling {
    Plain,
    Changed(String),
    Unknown,
}

/// What is open around the cursor.
#[derive(Clone, Copy, PartialEq)]
enum Open {
    Double,
    Paren,
    /// `$(…)`.
    Substitution,
    Tick,
    /// `${…}`, and whether it stands in double quotes, where `'` is text.
    Brace(bool),
}

fn spelled(text: &str) -> Spelling {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut open: Vec<Open> = Vec::new();
    let (mut at, mut changed, mut starts_word) = (0, false, true);
    while let Some(&current) = chars.get(at) {
        let next = chars.get(at + 1).copied();
        let top = open.last().copied();
        let double = top == Some(Open::Double);
        let literal = double || top == Some(Open::Brace(true));
        let begins = std::mem::replace(
            &mut starts_word,
            current.is_whitespace() || ";|&()<>`".contains(current),
        );
        match current {
            '\\' => {
                out.push(current);
                out.extend(next);
                at += 2;
                continue;
            }
            '$' if !literal && next == Some('\'') => {
                let Some((word, close)) = crate::parser_segments::ansi_c_word(&chars, at) else {
                    return Spelling::Unknown;
                };
                out.push('\'');
                out.push_str(&word.replace('\'', "'\\''"));
                out.push('\'');
                changed = true;
                at = close + 1;
                // One word half spelled by a program is not read here.
                if matches!(chars.get(at..), Some(['`', ..] | ['$', '(', ..])) {
                    return Spelling::Unknown;
                }
                continue;
            }
            '$' if !literal && next == Some('"') => {
                changed = true;
                at += 1;
                continue;
            }
            // Shells split and unescape an unquoted replacement differently.
            '$' if !literal && next == Some('{') && replaces(&chars[at + 2..]) => {
                return Spelling::Unknown;
            }
            '$' if matches!(next, Some('(' | '{')) => {
                open.push(if next == Some('(') {
                    Open::Substitution
                } else {
                    Open::Brace(literal)
                });
                out.push(current);
                out.extend(next);
                starts_word = next == Some('(');
                at += 2;
                continue;
            }
            '\'' if !literal => {
                let Some(length) = chars[at + 1..].iter().position(|c| *c == '\'') else {
                    return unread(changed);
                };
                // An older shell pairs this backtick though it is quoted.
                let inside = [Open::Substitution, Open::Tick];
                if open.iter().any(|part| inside.contains(part))
                    && chars[at + 1..at + 1 + length].contains(&'`')
                {
                    return Spelling::Unknown;
                }
                out.extend(&chars[at..at + length + 2]);
                at += length + 2;
                continue;
            }
            '#' if begins && !literal && !matches!(top, Some(Open::Brace(_))) => {
                let end = chars[at..]
                    .iter()
                    .position(|c| *c == '\n')
                    .map_or(chars.len(), |length| at + length);
                changed |= chars[at..end]
                    .iter()
                    .any(|c| matches!(c, '\'' | '"' | '\\' | '`'));
                // A line that holds only the comment goes with its newline,
                // which would otherwise read as an empty step.
                let whole_line = out
                    .rsplit('\n')
                    .next()
                    .is_none_or(|line| line.trim().is_empty());
                at = if whole_line { end + 1 } else { end };
                starts_word = true;
                continue;
            }
            '"' if double => {
                open.pop();
            }
            '"' => open.push(Open::Double),
            '`' if open.contains(&Open::Tick) => {
                while open.pop().is_some_and(|closed| closed != Open::Tick) {}
            }
            '`' => open.push(Open::Tick),
            '(' if !double => open.push(Open::Paren),
            ')' if matches!(top, Some(Open::Paren | Open::Substitution)) => {
                open.pop();
                let quoted = matches!(open.last(), Some(Open::Double | Open::Brace(true)));
                if top == Some(Open::Substitution)
                    && !quoted
                    && matches!(chars.get(at + 1..), Some(['$', '\'', ..]))
                {
                    return Spelling::Unknown;
                }
            }
            '}' if matches!(top, Some(Open::Brace(_))) => {
                open.pop();
            }
            _ => {}
        }
        out.push(current);
        at += 1;
    }
    match (open.is_empty(), changed) {
        (true, true) => Spelling::Changed(out),
        (true, false) => Spelling::Plain,
        (false, _) => unread(changed),
    }
}

/// Whether the text after `${` names a variable and then replaces part of it.
fn replaces(rest: &[char]) -> bool {
    let name = rest
        .iter()
        .take_while(|c| c.is_ascii_alphanumeric() || **c == '_')
        .count();
    name > 0 && rest.get(name) == Some(&'/')
}

/// A text whose quotes do not close. The parser judges that by itself unless
/// quoting it does not follow was already passed.
fn unread(changed: bool) -> Spelling {
    if changed {
        Spelling::Unknown
    } else {
        Spelling::Plain
    }
}

/// `text` with each `$'…'` word written in plain single quotes, its escapes
/// worked out, and without comments. The readers of steps and names take a
/// `\'` in such a word for its end, and one outside a word for the start of
/// another, so an escaped quote is written inside the other kind of quotes.
pub(super) fn without_ansi_c_quotes(text: &str) -> String {
    if !["$'", "#", "\\'", "\\\"", "\\\n"]
        .iter()
        .any(|own| text.contains(own))
    {
        return text.to_owned();
    }
    let mut characters: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut open: Vec<Open> = Vec::new();
    let (mut fresh, mut at) = (true, 0);
    let (mut deep, mut from) = (false, 0);
    while let Some(&current) = characters.get(at) {
        // What a `$` opens may stand on the next line.
        while current == '$' && characters[at + 1..].starts_with(&['\\', '\n']) {
            characters.drain(at + 1..at + 3);
        }
        // A quoted word inside another one, as in `"$(printf "a # ")"`, is read
        // by nobody, and its quotes would be paired with those around it.
        let was_deep = std::mem::replace(
            &mut deep,
            open.iter().filter(|own| **own == Open::Double).count() > 1,
        );
        if was_deep || deep {
            let own = out.split_off(from);
            out.push_str(&own.replace(['"', '\'', '#', '(', ')', '`', '\\'], "_"));
        }
        from = out.len();
        let next = characters.get(at + 1).copied();
        let top = open.last().copied();
        let double = top == Some(Open::Double);
        let literal = double || top == Some(Open::Brace(true));
        let within = open
            .split_last()
            .is_some_and(|(_, outer)| outer.contains(&Open::Double));
        // A command inside `"$(…)"` is followed to its end and left as it is.
        let inside = open.contains(&Open::Double);
        let begins = std::mem::replace(
            &mut fresh,
            !literal && (current.is_whitespace() || ";&|()`".contains(current)),
        );
        // A comment may hold an apostrophe that opens nothing.
        if current == '#' && begins && !literal && !matches!(top, Some(Open::Brace(_))) {
            let end = characters[at..].iter().position(|own| *own == '\n');
            let end = end.map_or(characters.len(), |end| at + end);
            if inside {
                out.extend(&characters[at..end]);
            }
            at = end;
            continue;
        }
        // The brackets of a `case` in there do not pair, so nothing past it is
        // taken for a comment.
        if inside && begins && !literal && characters[at..].starts_with(&['c', 'a', 's', 'e', ' '])
        {
            out.extend(&characters[at..]);
            break;
        }
        // The shell joins such a line to the next one, in the middle of a word
        // too.
        if current == '\\' && next == Some('\n') {
            fresh = begins;
            at += 2;
            continue;
        }
        let escaped = match (current, next) {
            ('\\', Some('\'')) if !inside && !literal => Some("\"'\""),
            ('\\', Some('"')) if !inside && !literal => Some("'\"'"),
            ('\\', Some('"')) if double && !within => Some("\"'\"'\""),
            _ => None,
        };
        if let Some(escaped) = escaped {
            out.push_str(escaped);
            at += 2;
            continue;
        }
        // An escaped character, or `$$`, opens nothing either.
        if current == '\\' || current == '$' && next == Some('$') && !literal {
            out.push(current);
            out.extend(next);
            at += 2;
            continue;
        }
        if current == '$' && next == Some('\'') && !literal {
            let mut end = at + 2;
            while characters.get(end).is_some_and(|own| *own != '\'') {
                end += 1 + usize::from(characters[end] == '\\');
            }
            let end = (end + 1).min(characters.len());
            let word: String = characters[at..end].iter().collect();
            at = end;
            if inside {
                out.push_str(&word);
                continue;
            }
            let plain = match crate::parser_segments::shell_tokens(&word, true).as_deref() {
                Ok([plain]) => plain.clone(),
                // Not a word that can be spelled here, nor a name to match.
                _ => "_".to_owned(),
            };
            out.push('\'');
            out.push_str(&plain.replace('\'', "'\"'\"'"));
            out.push('\'');
            continue;
        }
        if current == '\'' && !literal {
            let end = characters[at + 1..].iter().position(|own| *own == '\'');
            let end = end.map_or(characters.len(), |length| at + length + 2);
            out.extend(&characters[at..end]);
            at = end;
            continue;
        }
        if current == '$' && matches!(next, Some('(' | '{')) {
            open.push(if next == Some('(') {
                Open::Substitution
            } else {
                Open::Brace(literal)
            });
            out.push(current);
            out.extend(next);
            fresh = next == Some('(');
            at += 2;
            continue;
        }
        match current {
            '"' if double => drop(open.pop()),
            '"' => open.push(Open::Double),
            '`' if open.contains(&Open::Tick) => {
                while open.pop().is_some_and(|closed| closed != Open::Tick) {}
                fresh = false;
            }
            '`' => open.push(Open::Tick),
            '(' if !literal => open.push(Open::Paren),
            // A word goes on behind `$(…)`, so `#` there is part of it.
            ')' if matches!(top, Some(Open::Paren | Open::Substitution)) => {
                fresh = open.pop() == Some(Open::Paren);
            }
            '}' if matches!(top, Some(Open::Brace(_))) => drop(open.pop()),
            _ => {}
        }
        out.push(current);
        at += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::readings;

    fn plain(text: &str) -> Option<String> {
        readings(text).and_then(|found| found.get(1).cloned())
    }

    #[test]
    fn quoting_the_readers_do_not_follow_is_spelled_plainly() {
        for (text, expected) in [
            (r"echo $'\'' > notes.txt", r"echo ''\''' > notes.txt"),
            (r"echo hi > $'notes.txt'", "echo hi > 'notes.txt'"),
            ("echo hi > $\"notes.txt\"", "echo hi > \"notes.txt\""),
            ("# don't\nsleep 5 & echo hi", "sleep 5 & echo hi"),
            ("ls # don't\nsleep 5 & ls", "ls \nsleep 5 & ls"),
            (
                "echo \"$(printf $'\\'' > notes.txt)\"",
                "echo \"$(printf ''\\''' > notes.txt)\"",
            ),
        ] {
            assert_eq!(plain(text).as_deref(), Some(expected), "{text}");
        }
    }

    #[test]
    fn a_heredoc_body_is_blanked_only_when_it_quotes() {
        let text = "cat <<'EOF'\ndon't\nEOF\nsleep 5 &";
        assert_eq!(
            plain(text).as_deref(),
            Some("cat <<'EOF'\n     \nEOF\nsleep 5 &")
        );
        assert_eq!(plain("cat <<'EOF'\nplain\nEOF"), None);
    }

    #[test]
    fn plain_quoting_is_judged_once() {
        for text in [
            "grep 'foo$' notes.txt",
            "grep \"foo$\" notes.txt",
            "echo \"it's\" 'a # b' c#d",
            "echo \"${name:-it's}\" \"a $'b' c\"",
            r"echo \$\'a",
            "echo $# $$ ${#list}",
        ] {
            assert_eq!(readings(text), Some(vec![text.to_owned()]), "{text}");
        }
    }

    #[test]
    fn quoting_that_cannot_be_spelled_is_refused() {
        assert_eq!(readings("echo $'open > notes.txt"), None);
        assert_eq!(readings("echo $'a' \"open"), None);
        for text in [
            r"echo ${PWD//\//_}",
            "test \"$(grep -c '^| `w' notes.txt)\" -eq 3",
            "x=$'a'$(id)",
            "x=$(id)$'a'",
        ] {
            assert_eq!(readings(text), None, "{text}");
        }
        for text in [
            r#"echo "${PWD//\//_}""#,
            "echo \"$(grep -c 'a|b' notes.txt)\" 'a`b'",
            "echo ${name%/*} \"$(id)\"",
        ] {
            assert_eq!(readings(text), Some(vec![text.to_owned()]), "{text}");
        }
    }
}
