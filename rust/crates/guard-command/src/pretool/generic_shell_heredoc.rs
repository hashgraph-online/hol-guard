//! Here-document bodies a shell command only feeds as text, which the self-protection check
//! drops before it looks for the commands that run.

/// `command` without the bodies of its here-documents that only feed text: a quoted delimiter,
/// or a body with no command substitution. A body the shell would expand stays, and so does every
/// command line. An unclosed here-document runs to the end, as in the shell.
pub(super) fn without_data_heredocs(command: &str) -> String {
    let mut kept = Vec::new();
    let mut quote = Quotes::default();
    let mut lines = command.split('\n');
    while let Some(line) = lines.next() {
        kept.push(line);
        let delimiters;
        (delimiters, quote) = heredoc_delimiters(line, quote);
        for (quoted, strip_tabs, delimiter) in delimiters {
            let mut body = Vec::new();
            for body_line in lines.by_ref() {
                let end = if strip_tabs {
                    body_line.trim_start_matches('\t')
                } else {
                    body_line
                };
                if end == delimiter {
                    break;
                }
                body.push(body_line);
            }
            if !quoted
                && body
                    .iter()
                    .any(|line| line.contains("$(") || line.contains('`'))
            {
                kept.extend(body);
            }
        }
    }
    kept.join("\n")
}

/// The here-documents a line opens, in order: whether each delimiter is quoted, whether `<<-`
/// strips leading tabs, and the delimiter. Only shell syntax counts: a `<<` inside quotes or a
/// comment opens nothing, and one inside a substitution within double quotes does. `quotes` is
/// the quoting open where the line starts; the quoting open where it ends is returned with the
/// list.
fn heredoc_delimiters(line: &str, quotes: Quotes) -> (Vec<(bool, bool, String)>, Quotes) {
    let Quotes {
        open: mut quote,
        mut resume,
    } = quotes;
    let chars: Vec<char> = line.chars().collect();
    let mut found = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        let c = chars[at];
        at += 1;
        match (quote, c) {
            (Some(open), c) if c == open => quote = None,
            (Some('"'), '\\') => at += 1,
            // Arithmetic shifts with `<<`, and opens nothing.
            (Some('"') | None, '$') if chars[at..].starts_with(&['(', '(']) => {
                at = after_arithmetic(&chars, at + 2);
            }
            (None, '(') if chars.get(at) == Some(&'(') => at = after_arithmetic(&chars, at + 1),
            (Some('"'), '`') | (Some('"'), '$') if c == '`' || chars.get(at) == Some(&'(') => {
                if c == '$' {
                    at += 1;
                }
                resume.push('"');
                quote = None;
            }
            (Some(_), _) => {}
            (None, ')' | '`') if !resume.is_empty() => quote = resume.pop(),
            (None, '\\') => at += 1,
            (None, '\'' | '"') => quote = Some(c),
            (None, '#')
                if at == 1 || chars[at - 2].is_whitespace() || ";|&(".contains(chars[at - 2]) =>
            {
                break
            }
            (None, '<') if chars.get(at) == Some(&'<') => {
                at += 1;
                if chars.get(at) == Some(&'<') {
                    at += 1;
                    continue;
                }
                let strip_tabs = chars.get(at) == Some(&'-');
                if strip_tabs {
                    at += 1;
                }
                while chars.get(at).is_some_and(|c| *c == ' ' || *c == '\t') {
                    at += 1;
                }
                // The delimiter is one shell word: quoted blanks belong to it.
                let mut delimiter = String::new();
                let mut quoted = false;
                let mut inner: Option<char> = None;
                while let Some(&d) = chars.get(at) {
                    match (inner, d) {
                        (Some(open), d) if d == open => inner = None,
                        (Some(_), d) => delimiter.push(d),
                        (None, '\'' | '"') => {
                            inner = Some(d);
                            quoted = true;
                        }
                        (None, '\\') => {
                            quoted = true;
                            at += 1;
                            delimiter.extend(chars.get(at));
                        }
                        (None, d) if d.is_whitespace() || ";|&<>()".contains(d) => break,
                        (None, d) => delimiter.push(d),
                    }
                    at += 1;
                }
                if !delimiter.is_empty() {
                    found.push((quoted, strip_tabs, delimiter));
                }
            }
            (None, _) => {}
        }
    }
    (
        found,
        Quotes {
            open: quote,
            resume,
        },
    )
}

/// The quoting a here-document scan carries from one line to the next: the quote open, and the
/// quotes to return to when the substitutions opened inside them end.
#[derive(Default)]
struct Quotes {
    open: Option<char>,
    resume: Vec<char>,
}

/// Where an arithmetic expression whose text starts at `at` ends: after the `))` that closes
/// it, or at the end of the line.
fn after_arithmetic(chars: &[char], mut at: usize) -> usize {
    let mut depth = 0usize;
    while let Some(&c) = chars.get(at) {
        at += 1;
        match c {
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            ')' if chars.get(at) == Some(&')') => return at + 1,
            _ => {}
        }
    }
    at
}
