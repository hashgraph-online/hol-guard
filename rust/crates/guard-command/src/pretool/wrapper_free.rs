//! A command with its grouping and backgrounding taken off.
//!
//! `( X )`, `{ X; }` and `X &` run `X`, wherever they sit in a list, so a
//! command blocked on its own stays blocked inside them. Like the
//! redirect-free text, these readings only feed a second judgement that can
//! raise a decision and never lower one.

use guard_contracts::PreToolResultV1;

/// Whether the foreground refuses `job` too. A job that names an earlier one
/// (`$!`) cannot be read on its own, so it is asked again without that name.
/// Any other answer was the foreground's.
pub(super) fn refused_alone(job: &str, evaluate: impl Fn(&str) -> PreToolResultV1) -> bool {
    match crate::native_command_controls::foreground_text(job) {
        None => false,
        Some(text) if text == job => true,
        Some(text) => {
            let answer = evaluate(&text);
            answer.minimum_action == "block" && answer.reason_code == super::UNREAD
        }
    }
}

/// `command` with every group's brackets removed, and a final `&` dropped, or
/// `None` when that changes nothing.
pub(in crate::pretool) fn ungroup(command: &str) -> Option<String> {
    let command = command.trim();
    let text = remove_groups(command).unwrap_or_else(|| command.to_owned());
    let text = without_final_ampersand(&text);
    let text = text.trim();
    (!text.is_empty() && text != command).then(|| text.to_owned())
}

/// The background jobs of `command`, split at each lone `&` between two
/// commands, or nothing when it has none. An assignment stays in its own job:
/// one before a `&` runs in a subshell. A heredoc body stays with the job
/// that opened it, and a command after the `&` on that line stays with both.
pub(super) fn jobs(command: &str) -> Vec<String> {
    let chars: Vec<char> = command.chars().collect();
    let Some(found) = scan(&chars) else {
        return Vec::new();
    };
    if found.ampersands.is_empty() {
        return Vec::new();
    }
    let mut jobs = Vec::new();
    let mut start = 0;
    let mut fed: Vec<char> = Vec::new();
    let end = Ampersand {
        at: chars.len(),
        fed: false,
    };
    for Ampersand { at, fed: feeds } in found.ampersands.into_iter().chain([end]) {
        fed.extend(&chars[start.min(at)..at]);
        start = at + 1;
        if feeds {
            let alone = matches!(
                chars[start..].iter().find(|c| !matches!(c, ' ' | '\t')),
                Some('\n' | '#')
            );
            fed.push(if alone { ' ' } else { ';' });
            continue;
        }
        let job: String = std::mem::take(&mut fed).into_iter().collect();
        if !job.trim().is_empty() {
            jobs.push(job.trim().to_owned());
        }
    }
    jobs
}

/// `text` without the `&` that ends its last command, whatever comment
/// follows it. A `&` that ends a heredoc's closing line is not one.
fn without_final_ampersand(text: &str) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    match scan(&chars) {
        Some(found) => {
            if let Some(at) = found.last {
                chars[at] = ' ';
            }
            chars.into_iter().collect::<String>().trim_end().to_owned()
        }
        // An open quote hides where the commands end, so the text is taken at
        // its last character.
        None => {
            let text = text.trim_end();
            match text.strip_suffix('&') {
                Some(rest) if !rest.ends_with(['&', '|', '>', '<', ';', '\\']) => {
                    rest.trim_end().to_owned()
                }
                _ => text.to_owned(),
            }
        }
    }
}

/// A lone `&` with a command after it.
struct Ampersand {
    at: usize,
    /// A heredoc opened on its line has its body still to come.
    fed: bool,
}

/// What one pass over the unquoted top level of a command finds.
struct Scan {
    /// Lone `&` separators that have text after them.
    ampersands: Vec<Ampersand>,
    /// The lone `&` that has only a comment, or nothing, after it.
    last: Option<usize>,
    /// The brackets of groups opened in command position, and each `!` there.
    groups: Vec<(usize, char)>,
}

/// What encloses the character being read.
#[derive(Clone, Copy, PartialEq)]
enum Within {
    Group(char),
    /// Any other parenthesis: substitution, arithmetic, function or pattern.
    Parenthesis,
    Double,
    Parameter,
    Backtick,
}

/// `None` when a quote, group or substitution is left open, since nothing read
/// after it can be trusted.
fn scan(chars: &[char]) -> Option<Scan> {
    let mut found = Scan {
        ampersands: Vec::new(),
        last: None,
        groups: Vec::new(),
    };
    let mut open: Vec<Within> = Vec::new();
    let mut heredocs: Vec<String> = Vec::new();
    // Whether a command may start here.
    let mut start = true;
    let mut index = 0;
    while index < chars.len() {
        let current = chars[index];
        let next = chars.get(index + 1).copied();
        let ends_word = |at: usize| {
            chars.get(at).is_none_or(|c| {
                c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '<' | '>')
            })
        };
        if current == '\\' {
            index += 2;
            start = false;
            continue;
        }
        match open.last() {
            Some(Within::Double) => {
                match current {
                    '"' => {
                        open.pop();
                    }
                    '`' => open.push(Within::Backtick),
                    '$' if next == Some('(') => {
                        open.push(Within::Parenthesis);
                        index += 1;
                    }
                    '$' if next == Some('{') => {
                        open.push(Within::Parameter);
                        index += 1;
                    }
                    _ => {}
                }
                index += 1;
                continue;
            }
            Some(Within::Parameter) => {
                match current {
                    '}' => {
                        open.pop();
                    }
                    '\'' => {
                        index = super::quoted_end(chars, index);
                        continue;
                    }
                    '"' => open.push(Within::Double),
                    '$' if next == Some('{') => {
                        open.push(Within::Parameter);
                        index += 1;
                    }
                    _ => {}
                }
                index += 1;
                continue;
            }
            Some(Within::Backtick) if current == '`' => {
                open.pop();
                index += 1;
                continue;
            }
            _ => {}
        }
        match current {
            '\'' => {
                let end = super::quoted_end(chars, index);
                if chars.get(end - 1) != Some(&'\'') || end == index + 1 {
                    return None;
                }
                index = end;
                start = false;
                continue;
            }
            '"' => {
                open.push(Within::Double);
                start = false;
            }
            '`' => {
                open.push(Within::Backtick);
                start = false;
            }
            '$' if next == Some('{') => {
                open.push(Within::Parameter);
                index += 1;
                start = false;
            }
            '#' if index == 0 || ends_word(index - 1) => {
                while chars.get(index).is_some_and(|c| *c != '\n') {
                    index += 1;
                }
                continue;
            }
            '<' if next == Some('<') => {
                if chars.get(index + 2) == Some(&'<') {
                    index += 3;
                } else {
                    heredocs.extend(super::delimiter(chars, index + 2));
                    index += 2;
                }
                start = false;
                continue;
            }
            '\n' => {
                start = true;
                if !heredocs.is_empty() {
                    index = super::copy_bodies(chars, index + 1, &mut heredocs, &mut String::new());
                    continue;
                }
            }
            // `((` opens arithmetic and `()` defines a function: neither is
            // a group, and no group starts inside them.
            '(' if next == Some('(') => {
                open.extend([Within::Parenthesis, Within::Parenthesis]);
                index += 2;
                start = false;
                continue;
            }
            '(' if next == Some(')') => {
                index += 2;
                start = false;
                continue;
            }
            '(' => {
                if start {
                    found.groups.push((index, '('));
                    open.push(Within::Group('('));
                } else {
                    open.push(Within::Parenthesis);
                    start = true;
                }
            }
            ')' => {
                match open.pop() {
                    Some(Within::Group('(')) => {
                        found.groups.push((index, ')'));
                        start = false;
                    }
                    Some(Within::Parenthesis) => start = false,
                    // A `case` label closes a parenthesis it never opened.
                    None => start = true,
                    Some(_) => return None,
                }
            }
            '{' if start && next.is_some_and(char::is_whitespace) => {
                found.groups.push((index, '{'));
                open.push(Within::Group('{'));
            }
            '}' if start && ends_word(index + 1) && open.last() == Some(&Within::Group('{')) => {
                found.groups.push((index, '}'));
                open.pop();
                start = false;
            }
            '!' if start && next.is_some_and(char::is_whitespace) => {
                found.groups.push((index, '!'));
            }
            ';' | '|' => start = true,
            '&' => {
                let redirect = matches!(next, Some('>'))
                    || index
                        .checked_sub(1)
                        .is_some_and(|at| matches!(chars[at], '>' | '<'));
                let paired = next == Some('&')
                    || index
                        .checked_sub(1)
                        .is_some_and(|at| matches!(chars[at], '&' | '|' | ';'));
                if !redirect && !paired {
                    match after_comments(&chars[index + 1..]) {
                        None => found.last = Some(index),
                        Some(';' | ')' | '}') => {}
                        Some(_) => found.ampersands.push(Ampersand {
                            at: index,
                            fed: !heredocs.is_empty(),
                        }),
                    }
                }
                start = !redirect;
            }
            c if c.is_whitespace() => {}
            _ => {
                // The words after these still start a command.
                let word: String = chars[index..]
                    .iter()
                    .take_while(|c| c.is_ascii_alphabetic())
                    .collect();
                let leads = start
                    && ends_word(index + word.len())
                    && matches!(
                        word.as_str(),
                        "then" | "do" | "else" | "elif" | "if" | "while" | "until" | "time"
                    );
                if leads {
                    index += word.len();
                    continue;
                }
                start = false;
            }
        }
        index += 1;
    }
    open.is_empty().then_some(found)
}

/// The first character of what follows, past spaces and whole comments.
fn after_comments(chars: &[char]) -> Option<char> {
    let mut rest = chars.iter().copied().skip_while(|c| c.is_whitespace());
    loop {
        match rest.next()? {
            '#' => {
                rest.by_ref().find(|c| *c == '\n')?;
            }
            c if c.is_whitespace() => {}
            c => return Some(c),
        }
    }
}

/// `command` with each group's brackets gone, so its list joins the one around
/// it. The `;` or newline that only closed the group goes with them.
fn remove_groups(command: &str) -> Option<String> {
    let chars: Vec<char> = command.chars().collect();
    let groups = scan(&chars)?.groups;
    if !groups.iter().any(|(_, bracket)| *bracket != '!') {
        return None;
    }
    let mut out = String::with_capacity(command.len());
    let mut groups = groups.into_iter().peekable();
    for (index, current) in chars.into_iter().enumerate() {
        match groups.peek() {
            Some((at, bracket)) if *at == index => {
                if matches!(bracket, '}' | ')') {
                    let kept = out.trim_end_matches([' ', '\t', '\n']).len();
                    out.truncate(kept);
                    // Not an escaped `;`, and not half of a `;;`.
                    let closes = out.strip_suffix(';').is_some_and(|before| {
                        !before.ends_with('\\')
                            && (!before.ends_with(';') || before.ends_with("\\;"))
                    });
                    if closes {
                        out.pop();
                    }
                }
                out.push(' ');
                groups.next();
            }
            _ => out.push(current),
        }
    }
    Some(out.trim().to_owned())
}
