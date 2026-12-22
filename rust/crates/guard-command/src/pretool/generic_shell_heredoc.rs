//! Here-document bodies a shell command only feeds as text, which the self-protection check
//! drops before it looks for the commands that run.

/// `command` without the bodies of its here-documents that only feed text: a quoted delimiter,
/// or a body with no command substitution. A body the shell would expand stays, and so does every
/// command line. An unclosed here-document runs to the end, as in the shell.
pub(super) fn without_data_heredocs(command: &str) -> String {
    let mut kept = Vec::new();
    let mut context = Vec::new();
    let mut lines = command.split('\n');
    while let Some(line) = lines.next() {
        kept.push(line);
        let delimiters;
        (delimiters, context) = heredoc_delimiters(line, context);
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
/// strips leading tabs, and the delimiter. Only shell syntax counts: a `<<` inside quotes, a
/// comment or arithmetic opens nothing, and one inside a command substitution does, wherever
/// the substitution sits. `context` is what is open where the line starts; what is open where
/// it ends is returned with the list.
fn heredoc_delimiters(
    line: &str,
    mut context: Vec<Frame>,
) -> (Vec<(bool, bool, String)>, Vec<Frame>) {
    let chars: Vec<char> = line.chars().collect();
    let mut found = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        let c = chars[at];
        at += 1;
        let next = chars.get(at).copied();
        let top = context.last().copied();
        match (top, c) {
            (Some(Frame::Single), '\'') | (Some(Frame::Double), '"') => {
                context.pop();
            }
            (Some(Frame::Single), _) => {}
            (Some(Frame::Double) | Some(Frame::Arithmetic(_)), '\\') => at += 1,
            (Some(Frame::Double), '$') if next == Some('(') => {
                at = open_paren(&chars, at, &mut context)
            }
            (Some(Frame::Double), '`') => context.push(Frame::Backtick),
            (Some(Frame::Double), _) => {}
            (Some(Frame::Arithmetic(depth)), '(') => {
                set_top(&mut context, Frame::Arithmetic(depth + 1))
            }
            (Some(Frame::Arithmetic(depth)), ')') if depth > 0 => {
                set_top(&mut context, Frame::Arithmetic(depth - 1))
            }
            (Some(Frame::Arithmetic(_)), ')') => {
                if next == Some(')') {
                    at += 1;
                }
                context.pop();
            }
            (Some(Frame::Arithmetic(_)), '$') if next == Some('(') => {
                at = open_paren(&chars, at, &mut context)
            }
            (Some(Frame::Arithmetic(_)), '\'') => context.push(Frame::Single),
            (Some(Frame::Arithmetic(_)), '"') => context.push(Frame::Double),
            (Some(Frame::Arithmetic(_)), '`') => context.push(Frame::Backtick),
            (Some(Frame::Arithmetic(_)), _) => {}
            // Shell syntax: the top level, `$(…)` or a backtick substitution.
            (_, '\\') => at += 1,
            (_, '\'') => context.push(Frame::Single),
            (_, '"') => context.push(Frame::Double),
            (Some(Frame::Backtick), '`') => {
                context.pop();
            }
            (_, '`') => context.push(Frame::Backtick),
            (_, '$') if next == Some('(') => at = open_paren(&chars, at, &mut context),
            (_, '(') if next == Some('(') => {
                at += 1;
                context.push(Frame::Arithmetic(0));
            }
            (Some(Frame::Substitution(depth)), '(') => {
                set_top(&mut context, Frame::Substitution(depth + 1))
            }
            (Some(Frame::Substitution(depth)), ')') => {
                if depth == 0 {
                    context.pop();
                } else {
                    set_top(&mut context, Frame::Substitution(depth - 1));
                }
            }
            (_, '#')
                if at == 1 || chars[at - 2].is_whitespace() || ";|&(".contains(chars[at - 2]) =>
            {
                break
            }
            (_, '<') if next == Some('<') => {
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
                let (quoted, delimiter, end) = delimiter_word(&chars, at);
                at = end;
                if !delimiter.is_empty() {
                    found.push((quoted, strip_tabs, delimiter));
                }
            }
            (_, _) => {}
        }
    }
    (found, context)
}

/// The here-document delimiter word starting at `at`: whether it is quoted, the word with its
/// quoting removed, and where it ends. Quoted blanks belong to it.
fn delimiter_word(chars: &[char], mut at: usize) -> (bool, String, usize) {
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
    (quoted, delimiter, at)
}

/// Opens the `$(…)` or `$((…))` whose first `(` is at `at`, returning where its text starts.
fn open_paren(chars: &[char], at: usize, context: &mut Vec<Frame>) -> usize {
    if chars.get(at + 1) == Some(&'(') {
        context.push(Frame::Arithmetic(0));
        at + 2
    } else {
        context.push(Frame::Substitution(0));
        at + 1
    }
}

fn set_top(context: &mut [Frame], frame: Frame) {
    if let Some(top) = context.last_mut() {
        *top = frame;
    }
}

/// What a here-document scan has open, carried from one line to the next.
#[derive(Clone, Copy)]
enum Frame {
    Single,
    Double,
    Backtick,
    /// `$(…)`, with the plain parentheses open inside it.
    Substitution(usize),
    /// `$((…))` or `((…))`, with the plain parentheses open inside it.
    Arithmetic(usize),
}
